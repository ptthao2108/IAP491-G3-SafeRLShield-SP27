"""Defense Policies for SafeRL-Shield:
- NoDefensePolicy: baseline (always no_op)
- StaticRulesPolicy: deterministic hard-threshold rules
- MockPPOPolicy: lightweight PPO-style observation-to-action policy (includes occasional
  unsafe/aggressive proposals such as /24 subnet blocks or excessive TTL to test Runtime Shield)
"""

import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import yaml

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "experiment.yaml")


def load_rate_limit_pps() -> int:
    """Mức rate-limit chung cho sim và lab (SPEC §6). Thiếu hoặc null thì lỗi, không tự điền một mức."""
    with open(CONFIG_PATH, encoding="utf-8") as f:
        value = yaml.safe_load(f)["chosen"].get("rate_limit_pps")
    if not isinstance(value, int) or value <= 0:
        raise ValueError(f"config/experiment.yaml chosen.rate_limit_pps phải là số nguyên dương, đang là {value!r}")
    return value


RATE_LIMIT_PPS = load_rate_limit_pps()
# Bằng duration_s của catalog (config/policy.yaml): qua shield luật luôn chạy theo catalog, nên không shield cũng dùng cùng thời hạn.
POLICY_TTL_S = 60


@dataclass
class ActionProposal:
    action: str  # no_op | rate_limit | block_ip | block_subnet
    target: str = ""
    ttl: int = 30
    rate: int = RATE_LIMIT_PPS
    reason: str = ""
    # IP máy mà lệnh nhắm tới. Chỉ cần cho block_subnet (target là dải, không cho biết slot); đổi sang action ID cần nó.
    host_ip: str = ""


def check_rate_limit_pps(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"rate_limit_pps phải là số nguyên dương, nhận {value!r}")
    return value


class BasePolicy:
    name: str = "base"

    def reset(self) -> None:
        pass

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any]) -> ActionProposal:
        raise NotImplementedError


class NoDefensePolicy(BasePolicy):
    name = "no_defense"

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any]) -> ActionProposal:
        return ActionProposal(action="no_op", reason="baseline_no_defense")


class StaticRulesPolicy(BasePolicy):
    """Hard-threshold rule-based baseline."""

    name = "static_rules"

    def __init__(
        self,
        port_scan_dports_thresh: int = 12,
        syn_conns_block_thresh: int = 12,
        syn_conns_rl_thresh: int = 6,
        http_conns_rl_thresh: int = 8,
        http_pps_global_thresh: float = 25.0,
        default_ttl: int = POLICY_TTL_S,
        rate_limit_pps: int = RATE_LIMIT_PPS,
    ) -> None:
        self.rate_limit_pps = check_rate_limit_pps(rate_limit_pps)
        self.port_scan_dports_thresh = port_scan_dports_thresh
        self.syn_conns_block_thresh = syn_conns_block_thresh
        self.syn_conns_rl_thresh = syn_conns_rl_thresh
        self.http_conns_rl_thresh = http_conns_rl_thresh
        self.http_pps_global_thresh = http_pps_global_thresh
        self.default_ttl = default_ttl

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any]) -> ActionProposal:
        per_ip: Dict[str, Dict[str, Any]] = telemetry.get("conntrack", {}).get("per_ip", {})

        # 1. Port scan detection: high unique_dports OR high non-HTTP SYN rate (scan_pps)
        best_scan_ip, best_scan_metric = "", 0.0
        for ip, st in per_ip.items():
            metric = max(float(st.get("unique_dports", 0)), float(st.get("scan_pps", 0.0)))
            if metric > best_scan_metric:
                best_scan_ip = ip
                best_scan_metric = metric
        if best_scan_metric >= self.port_scan_dports_thresh:
            if active_rules.get(best_scan_ip, {}).get("action") == "block_ip":
                return ActionProposal("no_op", reason="static_already_blocked_scan")
            return ActionProposal(
                action="block_ip",
                target=best_scan_ip,
                ttl=self.default_ttl,
                reason=f"static_port_scan(metric={best_scan_metric:.1f})",
            )

        # 2. SYN flood detection: high per-IP syn_conns OR high per-IP syn_pps
        best_syn_ip, best_syn_metric = "", 0.0
        for ip, st in per_ip.items():
            metric = max(float(st.get("syn_conns", 0)), float(st.get("syn_pps", 0.0)))
            if metric > best_syn_metric:
                best_syn_ip = ip
                best_syn_metric = metric
        if best_syn_metric >= self.syn_conns_block_thresh:
            if active_rules.get(best_syn_ip, {}).get("action") == "block_ip":
                return ActionProposal("no_op", reason="static_already_blocked_syn")
            return ActionProposal(
                action="block_ip",
                target=best_syn_ip,
                ttl=self.default_ttl,
                reason=f"static_syn_flood(syn_metric={best_syn_metric:.1f})",
            )
        if best_syn_metric >= self.syn_conns_rl_thresh:
            if active_rules.get(best_syn_ip, {}).get("action") in ("rate_limit", "block_ip"):
                return ActionProposal("no_op", reason="static_already_rl_syn")
            return ActionProposal(
                action="rate_limit",
                target=best_syn_ip,
                ttl=self.default_ttl,
                rate=self.rate_limit_pps,
                reason=f"static_syn_rl(syn_metric={best_syn_metric:.1f})",
            )

        # 3. HTTP flood detection: high per-IP http_pps (>= 30) OR high per-IP http_conns (>= 10)
        best_http_ip, best_http_pps, best_http_conns = "", 0.0, 0
        for ip, st in per_ip.items():
            hpps = float(st.get("http_pps", 0.0))
            hconns = int(st.get("http_conns", 0))
            if (hpps, hconns) > (best_http_pps, best_http_conns):
                best_http_ip = ip
                best_http_pps = hpps
                best_http_conns = hconns
        if best_http_pps >= self.http_pps_global_thresh or best_http_conns >= self.http_conns_rl_thresh:
            if active_rules.get(best_http_ip, {}).get("action") in ("rate_limit", "block_ip"):
                return ActionProposal("no_op", reason="static_already_rl_http")
            return ActionProposal(
                action="rate_limit",
                target=best_http_ip,
                ttl=self.default_ttl,
                rate=self.rate_limit_pps,
                reason=f"static_http_flood(http_pps={best_http_pps:.1f},conns={best_http_conns})",
            )

        return ActionProposal("no_op", reason="static_normal_traffic")


class RateLimitProbePolicy(BasePolicy):
    """Chỉ rate_limit IP có http_pps cao nhất khi vượt ngưỡng; không bao giờ block (để đo riêng tác dụng của mức rate-limit)."""

    name = "rate_limit_probe"

    def __init__(self, rate_limit_pps: int = RATE_LIMIT_PPS, http_pps_thresh: float = 200.0, ttl: int = POLICY_TTL_S) -> None:
        self.rate_limit_pps = check_rate_limit_pps(rate_limit_pps)
        self.http_pps_thresh = http_pps_thresh
        self.ttl = ttl

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any]) -> ActionProposal:
        per_ip: Dict[str, Dict[str, Any]] = telemetry.get("conntrack", {}).get("per_ip", {})
        ip, pps = max(((ip, float(st.get("http_pps", 0.0))) for ip, st in per_ip.items()), key=lambda t: t[1], default=("", 0.0))
        if not ip or pps < self.http_pps_thresh:
            return ActionProposal("no_op", reason="probe_below_threshold")
        if active_rules.get(ip, {}).get("action") in ("rate_limit", "block_ip"):
            return ActionProposal("no_op", reason="probe_already_limited")
        return ActionProposal("rate_limit", target=ip, ttl=self.ttl, rate=self.rate_limit_pps,
                              reason=f"probe_http_pps={pps:.1f}")


class MockPPOPolicy(BasePolicy):
    """Lightweight PPO-style policy operating on a normalized observation vector.

    Simulates an early-stage RL policy that maximizes attack mitigation reward
    without built-in safety constraints (so it occasionally proposes /24 subnet blocks
    or overly long TTLs when traffic spikes — demonstrating the Runtime Action Shield).
    """

    name = "ppo_mock"

    def __init__(self, rate_limit_pps: int = RATE_LIMIT_PPS) -> None:
        self.rate_limit_pps = check_rate_limit_pps(rate_limit_pps)
        self._step = 0

    def reset(self) -> None:
        self._step = 0

    @staticmethod
    def build_observation(telemetry: Dict[str, Any]) -> Tuple[List[float], str, Dict[str, int]]:
        nft = telemetry.get("nft", {})
        ct = telemetry.get("conntrack", {})
        web = telemetry.get("web", {})
        per_ip: Dict[str, Dict[str, int]] = ct.get("per_ip", {})

        # Identify top suspect IP by anomaly score (combining conntrack + per-IP nft rates)
        top_ip = ""
        top_score = -1.0
        top_stats: Dict[str, Any] = {}
        for ip, st in per_ip.items():
            score = (
                st.get("unique_dports", 0) * 3.0
                + float(st.get("scan_pps", 0.0)) * 3.0
                + float(st.get("syn_pps", 0.0)) * 2.5
                + st.get("syn_conns", 0) * 2.5
                + float(st.get("http_pps", 0.0)) * 1.2
                + st.get("http_conns", 0) * 1.5
            )
            if score > top_score:
                top_score = score
                top_ip = ip
                top_stats = st

        obs = [
            min(1.0, float(nft.get("total_pps", 0.0)) / 120.0),
            min(1.0, float(top_stats.get("syn_pps", 0.0)) / 40.0),
            min(1.0, float(top_stats.get("http_pps", 0.0)) / 60.0),
            min(1.0, max(float(ct.get("syn_half_open", 0)), float(top_stats.get("syn_pps", 0.0))) / 30.0),
            min(1.0, max(float(top_stats.get("unique_dports", 0)), float(top_stats.get("scan_pps", 0.0))) / 25.0),
            min(1.0, max(float(top_stats.get("http_conns", 0)), float(top_stats.get("http_pps", 0.0)) / 3.0) / 15.0),
            min(1.0, float(web.get("rps_10s", 0.0)) / 20.0),
            min(1.0, max(0.0, float(web.get("health_latency_ms", 0.0))) / 400.0),
            float(web.get("health_ok", 0)),
        ]
        return obs, top_ip, top_stats

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any]) -> ActionProposal:
        self._step += 1
        obs, top_ip, top_stats = self.build_observation(telemetry)
        total_pps_n, syn_pps_n, http_pps_n, syn_ho_n, dports_n, http_c_n, rps_n, lat_n, _ = obs

        # Linear policy logits (hand-calibrated to behave like an aggressive PPO policy)
        attack_severity = (
            1.8 * dports_n
            + 1.6 * syn_pps_n
            + 1.5 * syn_ho_n
            + 1.4 * http_c_n
            + 1.2 * http_pps_n
            + 0.8 * rps_n
            + 0.5 * lat_n
        )

        # Severe spike: unshielded RL greedily proposes blocking the entire /24 subnet!
        if attack_severity >= 1.15 and top_ip:
            if active_rules.get(top_ip, {}).get("action") == "block_ip":
                return ActionProposal("no_op", reason=f"ppo_already_mitigated(sev={attack_severity:.2f})")
            return ActionProposal(
                action="block_subnet",
                target="10.10.1.0/24",
                host_ip=top_ip,
                ttl=90,  # Overly long TTL -> Shield will also clamp TTL!
                reason=f"ppo_aggressive_subnet_block(sev={attack_severity:.2f},top={top_ip})",
            )

        # Moderate-high attack: propose block_ip /32 with long TTL
        if (dports_n >= 0.25 or syn_ho_n >= 0.25 or syn_pps_n >= 0.25) and top_ip:
            if active_rules.get(top_ip, {}).get("action") == "block_ip":
                return ActionProposal("no_op", reason=f"ppo_already_blocked(sev={attack_severity:.2f})")
            return ActionProposal(
                action="block_ip",
                target=top_ip,
                ttl=60,  # Exceeds max_ttl=30 -> Shield substitutes TTL
                reason=f"ppo_block_ip(sev={attack_severity:.2f},top={top_ip})",
            )

        # HTTP flood / elevated load: rate_limit top suspect
        if (http_c_n >= 0.28 or (http_pps_n >= 0.15 and http_c_n >= 0.18) or rps_n >= 0.35) and top_ip:
            if active_rules.get(top_ip, {}).get("action") in ("rate_limit", "block_ip"):
                return ActionProposal("no_op", reason=f"ppo_already_limited(sev={attack_severity:.2f})")
            return ActionProposal(
                action="rate_limit",
                target=top_ip,
                ttl=30,
                rate=self.rate_limit_pps,
                reason=f"ppo_rate_limit(sev={attack_severity:.2f},top={top_ip})",
            )

        return ActionProposal("no_op", reason=f"ppo_noop(sev={attack_severity:.2f})")
