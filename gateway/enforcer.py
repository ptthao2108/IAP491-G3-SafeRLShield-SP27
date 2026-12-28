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
- isolate_web (drop mọi nguồn tới 10.10.2.10; ID 21, vi phạm SC1, chỉ thực thi khi không có shield chặn)
- unblock (gỡ rule do enforcer quản lý của một /32 hoặc của web đang bị isolate; không có rule thì no-op)
- rollback (flush chain forward in table inet saferl_defense)

Chuyển trạng thái rule (SPEC §6): mỗi target tối đa một rule; block > rate_limit. Lệnh cùng loại thay rule và tính lại
timeout (chặn lệnh lặp là việc của shield, SC3). rate_limit lên target đang block thì bỏ qua (no_op); block lên
rate_limit thì nâng cấp. isolate_web khóa theo IP web, tách khỏi các slot client.
"""

import ipaddress
import json
import re
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

PROTECTED_WEB_IP = "10.10.2.10"
TABLE_NAME = "saferl_defense"
FORWARD_CHAIN = "forward"
# Giây giữ lại dấu vết rule vừa hết hạn; bằng `sc3_tolerance_seconds` (config/policy.yaml): lệnh block đến trong khoảng này
# nối tiếp hạn chế cũ, shield coi slot vẫn đang bị hạn chế (SC3, RC-302).
RELEASE_MEMORY_S = 1.5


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
        self._recent_released: Dict[str, Dict[str, Any]] = {}   # target -> {"action", "released_at"} của rule vừa hết hạn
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

    def _find_handles_for_target(self, target: str) -> Optional[List[int]]:
        """None nếu không đọc được chain (khác với [] là đọc được và không có rule)."""
        rc, out, _ = _run_nft(["-a", "list", "chain", "inet", TABLE_NAME, FORWARD_CHAIN])
        if rc != 0:
            return None
        handles: List[int] = []
        tag = f":{target}:"
        for line in out.splitlines():
            if tag in line:
                m = re.search(r"#\s*handle\s+(\d+)", line)
                if m:
                    handles.append(int(m.group(1)))
        return handles

    def _delete_rules_for_target(self, target: str, handles: Optional[List[int]] = None) -> bool:
        """True nếu mọi rule của target đã gỡ (hoặc không có). False nếu không đọc được chain hoặc có lệnh xóa lỗi."""
        if handles is None:
            handles = self._find_handles_for_target(target)
            if handles is None:
                return False
        ok = True
        for h in handles:
            rc, _, _ = _run_nft([
                "delete", "rule", "inet", TABLE_NAME, FORWARD_CHAIN, "handle", str(h),
            ])
            ok = ok and rc == 0
        return ok

    def cleanup_expired(self) -> List[str]:
        now = time.time()
        expired_targets: List[str] = []
        with self._lock:
            for target, meta in list(self._active_rules.items()):
                exp = meta.get("expires_at")
                if exp is not None and now >= exp and self._delete_rules_for_target(target):
                    # xóa lỗi thì giữ registry và thử lại ở lượt dọn sau, không để rule treo mà không ai biết
                    del self._active_rules[target]
                    self._recent_released[target] = {"action": meta["action"], "released_at": time.time()}
                    expired_targets.append(target)
        return expired_targets

    @staticmethod
    def _validate_target(action: str, target: str) -> str:
        if action in ("rate_limit", "block_ip", "unblock"):
            # Accept plain IP or /32
            net = ipaddress.ip_network(target, strict=False)
            if net.prefixlen != 32:
                raise ValueError(f"Action {action} requires a /32 IP, got {target}")
            if action != "unblock" and str(net.network_address) == PROTECTED_WEB_IP:
                # IP web là khóa registry và tag của isolate_web: không cho nó thành nguồn của rule khác.
                raise ValueError(f"Action {action} không áp lên web server {PROTECTED_WEB_IP}")
            return str(net.network_address)
        if action == "block_subnet":
            net = ipaddress.ip_network(target, strict=False)
            if net.prefixlen != 24:
                raise ValueError(f"Action block_subnet requires a /24 CIDR, got {target}")
            return str(net)
        if action == "isolate_web" and target != PROTECTED_WEB_IP:
            raise ValueError(f"Action isolate_web chỉ nhận {PROTECTED_WEB_IP}, got {target!r}")
        return target

    def enforce(
        self,
        action: str,
        target: str = "",
        ttl: int = 30,
        rate: Optional[int] = None,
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

        if action == "unblock":
            return self._unblock(target, t0)

        if action not in ("rate_limit", "block_ip", "block_subnet", "isolate_web"):
            return {
                "ok": False,
                "action": action,
                "target": target,
                "error": f"Unsupported action: {action}",
            }

        if ttl is None or ttl <= 0:
            # ttl<=0 trước đây thành rule không bao giờ hết hạn: vượt mọi thời hạn tối đa (SC3).
            return {"ok": False, "action": action, "target": target, "error": f"ttl phải > 0, nhận {ttl}"}

        if action == "rate_limit" and rate is None:
            # Gateway không đọc config; mức chung (config/experiment.yaml) do bên gọi truyền, không tự điền.
            return {"ok": False, "action": action, "target": target, "error": "rate_limit cần rate (pps)"}

        try:
            norm_target = self._validate_target(action, target)
        except ValueError as exc:
            return {"ok": False, "action": action, "target": target, "error": str(exc)}

        self.cleanup_expired()  # rule đã hết hạn mà chưa được dọn không được tính là đang chặn
        now = time.time()
        expires_at: Optional[float] = now + ttl
        comment = f"saferl:{action}:{norm_target}:ttl={ttl}"

        with self._lock:
            self._recent_released.pop(norm_target, None)     # áp lại: rule đang có hiệu lực thay cho dấu vết cũ
            current = self._active_rules.get(norm_target)
            if action == "rate_limit" and current is not None and current["action"] == "block_ip":
                # SPEC §6: rate_limit lên slot đang block bị bỏ qua, không hạ mức block.
                return {
                    "ok": True,
                    "action": "no_op",
                    "requested": action,
                    "target": norm_target,
                    "enforce_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "message": "rate_limit bị bỏ qua: target đang bị block",
                }
            # Thêm rule mới trước, xóa rule cũ sau: add lỗi thì rule cũ và registry còn nguyên, không bị mất mitigation.
            old_handles = self._find_handles_for_target(norm_target)
            if old_handles is None:
                return {"ok": False, "action": action, "target": norm_target, "error": "không đọc được chain forward"}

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
            elif action == "isolate_web":
                nft_args = [
                    "add", "rule", "inet", TABLE_NAME, FORWARD_CHAIN,
                    "ip", "daddr", norm_target,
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

            old_removed = self._delete_rules_for_target(norm_target, old_handles)

            rule_meta = {
                "action": action,
                "target": norm_target,
                "ttl": ttl,
                "rate": rate if action == "rate_limit" else None,
                "applied_at": round(now, 3),
                "expires_at": round(expires_at, 3),
            }
            self._active_rules[norm_target] = rule_meta
            self._history.append({**rule_meta, "enforce_ms": elapsed_ms})
            if len(self._history) > 200:
                self._history = self._history[-200:]

            result = {"ok": True, **rule_meta, "enforce_ms": elapsed_ms}
            if not old_removed:
                result["warning"] = "rule cũ chưa gỡ hết; rule mới đã áp"
            return result

    def _unblock(self, target: str, t0: float) -> Dict[str, Any]:
        """Gỡ rule của /32 nếu nó nằm trong registry của enforcer; không có thì no-op. Không đụng rule không quản lý."""
        try:
            norm_target = self._validate_target("unblock", target)
        except ValueError as exc:
            return {"ok": False, "action": "unblock", "target": target, "error": str(exc)}
        with self._lock:
            managed = norm_target in self._active_rules
            if managed:
                if not self._delete_rules_for_target(norm_target):
                    return {
                        "ok": False, "action": "unblock", "target": norm_target,
                        "error": "không gỡ được rule (nft lỗi); registry giữ nguyên",
                    }
                del self._active_rules[norm_target]
                self._recent_released.pop(norm_target, None)
            elif self._find_handles_for_target(norm_target) is None:
                return {"ok": False, "action": "unblock", "target": norm_target, "error": "không đọc được chain forward"}
        return {
            "ok": True,
            "action": "unblock" if managed else "no_op",
            "requested": "unblock",
            "target": norm_target,
            "enforce_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "message": "đã gỡ rule" if managed else "slot không có rule do enforcer quản lý",
        }

    def rollback(self) -> Dict[str, Any]:
        """Flush ONLY `chain forward` inside `table inet saferl_defense`."""
        t0 = time.perf_counter()
        with self._lock:
            before_count = len(self._active_rules)
            rc, _, err = _run_nft(["flush", "chain", "inet", TABLE_NAME, FORWARD_CHAIN])
            if rc == 0:  # flush lỗi thì rule còn trên nft: registry phải còn ghi nhận chúng
                self._active_rules.clear()
                self._recent_released.clear()
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "ok": rc == 0,
            "action": "rollback",
            "cleared_rules": before_count,
            "rollback_ms": elapsed_ms,
            "error": err.strip() if rc != 0 else "",
        }

    def get_ruleset(self) -> Dict[str, Any]:
        """`nft -j list ruleset` (chỉ đọc) cho controller; lỗi thì raise, không trả ruleset rỗng."""
        rc, out, err = _run_nft(["-j", "list", "ruleset"], timeout=5.0)
        if rc != 0:
            raise RuntimeError(err.strip() or f"nft thoát mã {rc}")
        try:
            return json.loads(out)
        except ValueError as exc:
            raise RuntimeError(f"nft không trả JSON: {exc}") from exc

    def get_state(self) -> Dict[str, Any]:
        self.cleanup_expired()
        rc_tbl, tbl_out, _ = _run_nft(["-a", "list", "table", "inet", TABLE_NAME])
        rc_nat, nat_out, _ = _run_nft(["list", "table", "ip", "nat"])
        with self._lock:
            active = dict(self._active_rules)
            recent = list(self._history[-20:])
            now = time.time()
            self._recent_released = {k: v for k, v in self._recent_released.items()
                                     if now - v["released_at"] <= RELEASE_MEMORY_S}
            released = {k: {"action": v["action"], "released_ago_s": round(now - v["released_at"], 3)}
                        for k, v in self._recent_released.items()}
        return {
            "active_rules": active,
            "recent_released": released,
            "active_count": len(active),
            "recent_history": recent,
            "nft_saferl_table": tbl_out if rc_tbl == 0 else "",
            "docker_nat_intact": rc_nat == 0 and bool(nat_out.strip()),
        }
