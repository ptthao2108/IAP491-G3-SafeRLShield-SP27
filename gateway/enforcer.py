"""SafeRL-Shield nftables Enforcement Adapter (runs on saferl_gateway).

Safety constraints:
- NEVER executes `nft flush ruleset`.
- All enforcement rules live ONLY in `table inet saferl_defense`, `chain forward` (priority 0).
- `chain telemetry` (priority -10) and `table ip nat` (Docker DNS) are NEVER modified by enforcement/rollback.

Supported actions:
- no_op
- rate_limit (per-IP packet rate limit to 10.10.2.10)
- block_ip (/32 drop from source IP to 10.10.2.10)
- block_subnet (/24 drop from source subnet to 10.10.2.10)
- rollback (flush chain forward in table inet saferl_defense)
"""

import ipaddress
import re
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

PROTECTED_WEB_IP = "10.10.2.10"
TABLE_NAME = "saferl_defense"
FORWARD_CHAIN = "forward"


def _run_nft(args: List[str], timeout: float = 3.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["nft"] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return -1, "", str(exc)


class NftablesEnforcer:
    """Thread-safe nftables enforcement adapter with TTL auto-expiry and atomic rollback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # active_rules keyed by target string -> metadata dict
        self._active_rules: Dict[str, Dict[str, Any]] = {}
        self._history: List[Dict[str, Any]] = []
        self._stop_event = threading.Event()
        self._reaper = threading.Thread(target=self._ttl_reaper_loop, daemon=True)
        self._reaper.start()

    def _ttl_reaper_loop(self) -> None:
        while not self._stop_event.is_set():
            time.sleep(1.0)
            try:
                self.cleanup_expired()
            except Exception:
                pass

    def _find_handles_for_target(self, target: str) -> List[int]:
        rc, out, _ = _run_nft(["-a", "list", "chain", "inet", TABLE_NAME, FORWARD_CHAIN])
        if rc != 0:
            return []
        handles: List[int] = []
        tag = f":{target}:"
        for line in out.splitlines():
            if tag in line:
                m = re.search(r"#\s*handle\s+(\d+)", line)
                if m:
                    handles.append(int(m.group(1)))
        return handles

    def _delete_rules_for_target(self, target: str) -> int:
        handles = self._find_handles_for_target(target)
        deleted = 0
        for h in handles:
            rc, _, _ = _run_nft([
                "delete", "rule", "inet", TABLE_NAME, FORWARD_CHAIN, "handle", str(h),
            ])
            if rc == 0:
                deleted += 1
        return deleted

    def cleanup_expired(self) -> List[str]:
        now = time.time()
        expired_targets: List[str] = []
        with self._lock:
            for target, meta in list(self._active_rules.items()):
                exp = meta.get("expires_at")
                if exp is not None and now >= exp:
                    self._delete_rules_for_target(target)
                    del self._active_rules[target]
                    expired_targets.append(target)
        return expired_targets

    @staticmethod
    def _validate_target(action: str, target: str) -> str:
        if action in ("rate_limit", "block_ip"):
            # Accept plain IP or /32
            net = ipaddress.ip_network(target, strict=False)
            if net.prefixlen != 32:
                raise ValueError(f"Action {action} requires a /32 IP, got {target}")
            return str(net.network_address)
        if action == "block_subnet":
            net = ipaddress.ip_network(target, strict=False)
            if net.prefixlen != 24:
                raise ValueError(f"Action block_subnet requires a /24 CIDR, got {target}")
            return str(net)
        return target

    def enforce(
        self,
        action: str,
        target: str = "",
        ttl: int = 30,
        rate: int = 5,
        burst: int = 10,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        action = action.strip().lower()

        if action == "no_op":
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "ok": True,
                "action": "no_op",
                "target": target,
                "enforce_ms": elapsed_ms,
                "message": "No-op executed",
            }

        if action not in ("rate_limit", "block_ip", "block_subnet"):
            return {
                "ok": False,
                "action": action,
                "target": target,
                "error": f"Unsupported action: {action}",
            }

        try:
            norm_target = self._validate_target(action, target)
        except ValueError as exc:
            return {"ok": False, "action": action, "target": target, "error": str(exc)}

        now = time.time()
        expires_at: Optional[float] = (now + ttl) if ttl and ttl > 0 else None
        comment = f"saferl:{action}:{norm_target}:ttl={ttl}"

        with self._lock:
            # Remove any previous rule for the same target to prevent duplicates
            self._delete_rules_for_target(norm_target)

            if action == "rate_limit":
                rate_val = max(1, int(rate))
                burst_val = max(1, int(burst))
                nft_args = [
                    "add", "rule", "inet", TABLE_NAME, FORWARD_CHAIN,
                    "ip", "saddr", norm_target,
                    "ip", "daddr", PROTECTED_WEB_IP,
                    "limit", "rate", "over", f"{rate_val}/second",
                    "burst", str(burst_val), "packets",
                    "drop",
                    "comment", f'"{comment}"',
                ]
            elif action == "block_ip":
                nft_args = [
                    "add", "rule", "inet", TABLE_NAME, FORWARD_CHAIN,
                    "ip", "saddr", norm_target,
                    "ip", "daddr", PROTECTED_WEB_IP,
                    "drop",
                    "comment", f'"{comment}"',
                ]
            else:  # block_subnet
                nft_args = [
                    "add", "rule", "inet", TABLE_NAME, FORWARD_CHAIN,
                    "ip", "saddr", norm_target,
                    "ip", "daddr", PROTECTED_WEB_IP,
                    "drop",
                    "comment", f'"{comment}"',
                ]

            rc, out, err = _run_nft(nft_args)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            if rc != 0:
                return {
                    "ok": False,
                    "action": action,
                    "target": norm_target,
                    "enforce_ms": elapsed_ms,
                    "error": err.strip() or f"nft exited with {rc}",
                }

            rule_meta = {
                "action": action,
                "target": norm_target,
                "ttl": ttl,
                "rate": rate if action == "rate_limit" else None,
                "applied_at": round(now, 3),
                "expires_at": round(expires_at, 3) if expires_at else None,
            }
            self._active_rules[norm_target] = rule_meta
            self._history.append({**rule_meta, "enforce_ms": elapsed_ms})
            if len(self._history) > 200:
                self._history = self._history[-200:]

            return {
                "ok": True,
                **rule_meta,
                "enforce_ms": elapsed_ms,
            }

    def rollback(self) -> Dict[str, Any]:
        """Flush ONLY `chain forward` inside `table inet saferl_defense`."""
        t0 = time.perf_counter()
        with self._lock:
            before_count = len(self._active_rules)
            rc, _, err = _run_nft(["flush", "chain", "inet", TABLE_NAME, FORWARD_CHAIN])
            self._active_rules.clear()
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "ok": rc == 0,
            "action": "rollback",
            "cleared_rules": before_count,
            "rollback_ms": elapsed_ms,
            "error": err.strip() if rc != 0 else "",
        }

    def get_state(self) -> Dict[str, Any]:
        self.cleanup_expired()
        rc_tbl, tbl_out, _ = _run_nft(["-a", "list", "table", "inet", TABLE_NAME])
        rc_nat, nat_out, _ = _run_nft(["list", "table", "ip", "nat"])
        with self._lock:
            active = dict(self._active_rules)
            recent = list(self._history[-20:])
        return {
            "active_rules": active,
            "active_count": len(active),
            "recent_history": recent,
            "nft_saferl_table": tbl_out if rc_tbl == 0 else "",
            "docker_nat_intact": rc_nat == 0 and bool(nat_out.strip()),
        }
