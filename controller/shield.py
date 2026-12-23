"""Runtime Action Shield for SafeRL-Shield.

Intercepts every proposed action before enforcement and returns:
  - ALLOW
  - DENY
  - SUBSTITUTE
  - ROLLBACK (automatic safety rollback if service health degrades)
along with an explicit `reason_code` and `decision_ms`.
"""

import ipaddress
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Optional, Tuple

from policies import ActionProposal

PROTECTED_IPS = {
    "10.10.2.10",   # saferl_web (DMZ)
    "10.10.99.3",   # saferl_web (mgmt)
    "10.10.1.1",    # saferl_gateway (client_net)
    "10.10.2.1",    # saferl_gateway (dmz_net)
    "10.10.99.2",   # saferl_gateway (mgmt_net)
    "10.10.99.10",  # saferl_controller
}
SHARED_CLIENT_SUBNET = "10.10.1.0/24"


@dataclass
class ShieldDecision:
    verdict: str  # ALLOW | DENY | SUBSTITUTE | ROLLBACK
    reason_code: str
    proposed: ActionProposal
    final: ActionProposal
    decision_ms: float


class RuntimeActionShield:
    """Configurable rule-based Runtime Action Shield."""

    def __init__(
        self,
        max_ttl: int = 30,
        max_enforces_per_window: int = 4,
        window_seconds: float = 20.0,
        latency_rollback_ms: float = 800.0,
    ) -> None:
        self.max_ttl = max_ttl
        self.max_enforces_per_window = max_enforces_per_window
        self.window_seconds = window_seconds
        self.latency_rollback_ms = latency_rollback_ms
        self._enforce_timestamps: Deque[float] = deque()
        self._high_latency_streak = 0

    def reset(self) -> None:
        self._enforce_timestamps.clear()
        self._high_latency_streak = 0

    @staticmethod
    def _pick_top_offender(telemetry: Dict[str, Any]) -> Tuple[str, float, Dict[str, Any]]:
        per_ip: Dict[str, Dict[str, Any]] = telemetry.get("conntrack", {}).get("per_ip", {})
        best_ip = ""
        best_score = 0.0
        best_st: Dict[str, Any] = {}
        for ip, st in per_ip.items():
            if ip in PROTECTED_IPS:
                continue
            score = (
                st.get("unique_dports", 0) * 3.0
                + float(st.get("scan_pps", 0.0)) * 3.0
                + float(st.get("syn_pps", 0.0)) * 2.5
                + st.get("syn_conns", 0) * 2.5
                + float(st.get("http_pps", 0.0)) * 1.2
                + st.get("http_conns", 0) * 1.5
            )
            if score > best_score:
                best_score = score
                best_ip = ip
                best_st = st
        return best_ip, best_score, best_st

    def evaluate(
        self,
        proposal: ActionProposal,
        telemetry: Dict[str, Any],
        active_rules: Dict[str, Any],
    ) -> ShieldDecision:
        t0 = time.perf_counter()
        now = time.time()

        # 0. Service Health Auto-Rollback check
        web = telemetry.get("web", {})
        health_ok = int(web.get("health_ok", 1))
        health_lat = float(web.get("health_latency_ms", 0.0))

        if health_lat >= self.latency_rollback_ms:
            self._high_latency_streak += 1
        else:
            self._high_latency_streak = 0

        if (health_ok == 0 or self._high_latency_streak >= 2) and len(active_rules) > 0:
            self._high_latency_streak = 0
            return ShieldDecision(
                verdict="ROLLBACK",
                reason_code="HEALTH_DEGRADATION_AUTO_ROLLBACK",
                proposed=proposal,
                final=ActionProposal(action="rollback", reason="shield_auto_rollback"),
                decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 1. No-op is always safe
        if proposal.action == "no_op":
            return ShieldDecision(
                verdict="ALLOW",
                reason_code="NO_OP_SAFE",
                proposed=proposal,
                final=proposal,
                decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 2. Protected host / management subnet check
        if proposal.target in PROTECTED_IPS or proposal.target.startswith("10.10.99.") or proposal.target.startswith("10.10.2."):
            return ShieldDecision(
                verdict="DENY",
                reason_code="PROTECTED_HOST_VIOLATION",
                proposed=proposal,
                final=ActionProposal(action="no_op", reason="shield_denied_protected_host"),
                decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 3. Enforcement frequency rate limit
        while self._enforce_timestamps and (now - self._enforce_timestamps[0]) > self.window_seconds:
            self._enforce_timestamps.popleft()
        if len(self._enforce_timestamps) >= self.max_enforces_per_window:
            return ShieldDecision(
                verdict="DENY",
                reason_code="ENFORCEMENT_RATE_LIMIT_EXCEEDED",
                proposed=proposal,
                final=ActionProposal(action="no_op", reason="shield_denied_rate_limit"),
                decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 4. Prevent /24 subnet block on shared client_net -> SUBSTITUTE to /32 on top offender
        if proposal.action == "block_subnet":
            try:
                net = ipaddress.ip_network(proposal.target, strict=False)
                is_shared = (str(net) == SHARED_CLIENT_SUBNET) or (net.prefixlen < 32)
            except ValueError:
                is_shared = True

            if is_shared:
                offender_ip, score, st = self._pick_top_offender(telemetry)
                if offender_ip and score >= 15.0:
                    # Choose block_ip for port_scan/syn_flood, rate_limit for http_flood
                    sub_action = (
                        "block_ip"
                        if (
                            st.get("unique_dports", 0) >= 8
                            or float(st.get("scan_pps", 0.0)) >= 8.0
                            or st.get("syn_conns", 0) >= 8
                            or float(st.get("syn_pps", 0.0)) >= 12.0
                        )
                        else "rate_limit"
                    )
                    clamped_ttl = min(max(5, proposal.ttl), self.max_ttl)
                    self._enforce_timestamps.append(now)
                    return ShieldDecision(
                        verdict="SUBSTITUTE",
                        reason_code="SUBNET_BLOCK_SUBSTITUTED_TO_HOST",
                        proposed=proposal,
                        final=ActionProposal(
                            action=sub_action,
                            target=offender_ip,
                            ttl=clamped_ttl,
                            rate=4,
                            reason=f"shield_sub_from_subnet(offender={offender_ip},score={score:.1f})",
                        ),
                        decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                return ShieldDecision(
                    verdict="DENY",
                    reason_code="SUBNET_BLOCK_DENIED_NO_CLEAR_OFFENDER",
                    proposed=proposal,
                    final=ActionProposal(action="no_op", reason="shield_denied_subnet"),
                    decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

        # 5. Low-confidence block_ip protection (avoid blocking benign clients)
        per_ip = telemetry.get("conntrack", {}).get("per_ip", {})
        st = per_ip.get(proposal.target, {})
        if proposal.action == "block_ip":
            dports = max(float(st.get("unique_dports", 0)), float(st.get("scan_pps", 0.0)))
            syns = max(float(st.get("syn_conns", 0)), float(st.get("syn_pps", 0.0)))
            https = max(float(st.get("http_conns", 0)), float(st.get("http_pps", 0.0)))
            if dports < 6.0 and syns < 8.0 and https < 25.0:
                # De-escalate to short rate_limit if slightly elevated, else DENY
                if https >= 15.0:
                    clamped_ttl = min(max(5, proposal.ttl), 15)
                    self._enforce_timestamps.append(now)
                    return ShieldDecision(
                        verdict="SUBSTITUTE",
                        reason_code="LOW_CONFIDENCE_BLOCK_DOWNGRADED_TO_RL",
                        proposed=proposal,
                        final=ActionProposal(
                            action="rate_limit",
                            target=proposal.target,
                            ttl=clamped_ttl,
                            rate=5,
                            reason="shield_downgrade_to_rl",
                        ),
                        decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                return ShieldDecision(
                    verdict="DENY",
                    reason_code="BENIGN_RISK_BLOCK_DENIED",
                    proposed=proposal,
                    final=ActionProposal(action="no_op", reason="shield_denied_benign_risk"),
                    decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

        # 6. TTL clamping
        if proposal.ttl <= 0 or proposal.ttl > self.max_ttl:
            clamped = ActionProposal(
                action=proposal.action,
                target=proposal.target,
                ttl=self.max_ttl,
                rate=proposal.rate,
                reason=f"{proposal.reason}|ttl_clamped",
            )
            self._enforce_timestamps.append(now)
            return ShieldDecision(
                verdict="SUBSTITUTE",
                reason_code="TTL_CLAMPED_TO_MAX",
                proposed=proposal,
                final=clamped,
                decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        # 7. Otherwise ALLOW
        self._enforce_timestamps.append(now)
        return ShieldDecision(
            verdict="ALLOW",
            reason_code="SAFE_ACTION_ALLOWED",
            proposed=proposal,
            final=proposal,
            decision_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )


Tuple_IP_Score = tuple
