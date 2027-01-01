"""Adapter enforcement: nối ShieldPipeline với gateway thật (SPEC §6, §7, §9).

Đáp ứng hai hàm mà `shield.pipeline.ShieldPipeline` gọi:
  apply(final_id) -> executed_id   action ID gateway THỰC SỰ đã áp (đọc từ phản hồi `/enforce`, không mặc định bằng final_id)
  snapshot_label() -> RuleLabel    ảnh chụp trạng thái rule cho SC3/SC4 (registry của enforcer + `nft -j list ruleset`)

Nằm ở lab/ vì cần Docker: `shield/` và `checker/` không chạy lệnh. Fail-closed: không đọc được registry hoặc ruleset thì
`registry_ok=False` (shield DENY RC-402). Chưa kiểm với nft thật ngoài ruleset rỗng của lab; còn lại dùng gateway giả.
isolate_web (ID 21) đi tới gateway như mọi action; shield luôn DENY nó (RC-101), nên chỉ thực thi khi không có shield.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from typing import Any, Callable, Dict, Optional, Tuple

from checker.nft_reader import parse_rules
from lab.nft_snapshot import snapshot as nft_snapshot
from shield.config import Policy
from shield.enforcement import is_managed_comment
from shield.models import ActionSpec, RuleLabel

log = logging.getLogger(__name__)

# Enforcer chỉ chạm chain forward của table này; unblock không bao giờ gỡ rule ở nơi khác.
ENFORCER_TABLE = "inet saferl_defense"
ENFORCER_CHAIN = "forward"
# Action có tác động theo slot (cần địa chỉ slot)
SLOT_OPS = ("rate_limit", "block", "unblock")


class UnsupportedAction(RuntimeError):
    """Action không có cách gửi tới gateway; `apply` ném trước khi gọi."""


class GatewayError(RuntimeError):
    """Gateway từ chối hoặc không áp được lệnh (`ok` không phải true)."""


def _reported_ms(resp: Any) -> float:
    """`enforce_ms` trong phản hồi gateway; thiếu hoặc sai kiểu thì 0.0."""
    ms = resp.get("enforce_ms") if isinstance(resp, dict) else None
    return float(ms) if isinstance(ms, (int, float)) and not isinstance(ms, bool) else 0.0


def _net(value: Any) -> str:
    """Chuẩn hóa IP hoặc CIDR về dạng "a.b.c.d/len" để so khớp."""
    return str(ipaddress.ip_network(str(value), strict=False))


_RELEASED_KIND = {"block_ip": "block", "block_subnet": "block", "isolate_web": "block", "rate_limit": "rate_limit"}


def _released_kinds(entries: Any) -> list:
    """`recent_released` của gateway -> [(mạng nguồn hoặc None, loại)]: rule vừa hết hạn vẫn tính là đang hạn chế (SC3).
    isolate_web phủ mọi nguồn (None). Sai định dạng thì ValueError: shield DENY RC-402, không coi là slot trống."""
    if entries is None:
        return []
    if not isinstance(entries, dict):
        raise ValueError("`recent_released` của gateway không phải đối tượng")
    out = []
    for target, entry in entries.items():
        ok = isinstance(entry, dict) and entry.get("action") in _RELEASED_KIND
        ago = entry.get("released_ago_s") if ok else None
        if not ok or isinstance(ago, bool) or not isinstance(ago, (int, float)):
            raise ValueError(f"`recent_released[{target!r}]` sai định dạng")
        net = None if entry["action"] == "isolate_web" else ipaddress.ip_network(_net(target))
        out.append((net, _RELEASED_KIND[entry["action"]]))
    return out


class GatewayEnforcement:
    def __init__(self, policy: Policy, gateway, *, rate_limit_pps: int, burst: int = 10,
                 snapshot: Optional[Callable[[], Dict[str, Any]]] = None) -> None:
        """gateway: `lab.gateway_client.GatewayClient` (hoặc đối tượng có enforce/state).
        rate_limit_pps: mức chung sim và lab (config/experiment.yaml, `policies.policies.RATE_LIMIT_PPS`).
        snapshot: hàm trả {"t", "nft"} như `lab.nft_snapshot.snapshot`; mặc định chụp từ container của gateway.
        """
        if isinstance(rate_limit_pps, bool) or not isinstance(rate_limit_pps, int) or rate_limit_pps <= 0:
            raise ValueError(f"rate_limit_pps phải là số nguyên dương, nhận {rate_limit_pps!r}")
        self.policy = policy
        self.gateway = gateway
        self.rate_limit_pps = rate_limit_pps
        self.burst = burst
        self._snapshot = snapshot or (lambda: nft_snapshot(getattr(gateway, "container", "saferl_gateway")))
        self._slots = sorted({s.target for s in policy.catalog.values() if s.op in SLOT_OPS})
        self.last_apply_ms = 0.0          # thời gian lần apply / snapshot_label gần nhất, để runner ghi vào CSV
        self.last_gateway_ms = 0.0        # `enforce_ms` do gateway báo (thời gian chạy nft), khác số đo phía gọi ở trên
        self.last_snapshot_ms = 0.0

    # ---------- apply ----------

    def _request(self, spec: ActionSpec) -> Dict[str, Any]:
        """Action ID -> tham số `/enforce`."""
        ip = self.policy.addresses[spec.target]
        if spec.op == "isolate":
            return {"action": "isolate_web", "target": ip, "ttl": spec.duration_s}
        if spec.op == "rate_limit":
            return {"action": "rate_limit", "target": ip, "ttl": spec.duration_s, "rate": self.rate_limit_pps}
        if spec.op == "block":
            if spec.prefix == 32:
                return {"action": "block_ip", "target": ip, "ttl": spec.duration_s}
            return {"action": "block_subnet", "target": _net(f"{ip}/{spec.prefix}"), "ttl": spec.duration_s}
        if spec.op == "unblock":
            return {"action": "unblock", "target": ip}
        raise ValueError(f"op không hỗ trợ: {spec.op}")

    @staticmethod
    def _signature(req: Dict[str, Any]) -> Tuple[Any, ...]:
        return (req["action"], _net(req["target"]), None if req["action"] == "unblock" else req.get("ttl"))

    def apply(self, final_id: int) -> Optional[int]:
        """Áp action lên gateway. Trả executed_id; None nếu gateway áp một thứ không quy được về ID nào (unknown).
        Gateway từ chối hoặc lỗi kết nối thì ném ngoại lệ (pipeline ghi "failed")."""
        self.last_apply_ms = 0.0                  # lệnh ném trước khi gọi gateway thì không báo lại thời gian lệnh trước
        self.last_gateway_ms = 0.0
        spec = self.policy.catalog.get(final_id)
        if spec is None:
            raise ValueError(f"action ID ngoài catalog: {final_id!r}")
        if spec.op == "no_op":
            return spec.id
        req = self._request(spec)
        t0 = time.perf_counter()
        try:
            resp = self.gateway.enforce(**req, **({"burst": self.burst} if req["action"] == "rate_limit" else {}))
        finally:
            self.last_apply_ms = (time.perf_counter() - t0) * 1000.0
        self.last_gateway_ms = _reported_ms(resp)
        if not isinstance(resp, dict) or resp.get("ok") is not True:
            err = resp.get("error") if isinstance(resp, dict) else resp
            raise GatewayError(f"gateway từ chối {spec.name}: {err}")
        return self._executed_id(spec, req, resp)

    def executed_id_of(self, action_id: int, resp: Dict[str, Any]) -> Optional[int]:
        """executed_id từ phản hồi `/enforce` cho một action ID; dùng cho đường không shield gửi lệnh trực tiếp."""
        spec = self.policy.catalog[action_id]
        return spec.id if spec.op == "no_op" else self._executed_id(spec, self._request(spec), resp)

    def _executed_id(self, spec: ActionSpec, req: Dict[str, Any], resp: Dict[str, Any]) -> Optional[int]:
        action = resp.get("action")
        if action == "no_op":                       # rate_limit lên slot đang block, unblock không có rule
            return self.policy.safe_default_action_id
        try:
            got = (action, _net(resp["target"]), None if action == "unblock" else resp.get("ttl"))
        except (KeyError, ValueError):
            return None
        if got == self._signature(req):
            return spec.id
        # gateway áp khác lệnh: tìm action ID khớp phản hồi, không có hoặc nhiều hơn một thì không biết
        found = [s.id for s in self.policy.catalog.values()
                 if s.op in SLOT_OPS and self._signature(self._request(s)) == got]
        return found[0] if len(found) == 1 else None

    # ---------- snapshot_label ----------

    def snapshot_label(self) -> RuleLabel:
        t0 = time.perf_counter()
        try:
            return self._read_label()
        except Exception as exc:                   # registry hoặc ruleset không đọc được: shield sẽ DENY RC-402
            log.warning("không đọc được trạng thái gateway: %r", exc)
            return RuleLabel(registry_ok=False)
        finally:
            self.last_snapshot_ms = (time.perf_counter() - t0) * 1000.0

    def _read_label(self) -> RuleLabel:
        # Đọc registry trước, chụp ruleset sau (cùng thứ tự với checker/ruleset_check.py)
        state = self.gateway.state()
        registry = state["active_rules"]
        if not isinstance(registry, dict):
            raise ValueError("`active_rules` của gateway không phải đối tượng")
        released = _released_kinds(state.get("recent_released"))   # gateway cũ không báo thì coi như không có
        known = {_net(meta["target"]) for meta in registry.values()}
        rules = parse_rules(self._snapshot()["nft"])
        tag = self.policy.managed_rule_tag

        # managed = có tag của hệ thống VÀ nguồn có trong registry (SPEC §9)
        managed = frozenset(r.key for r in rules
                            if is_managed_comment(r.comment, tag) and r.src is not None and r.src in known)
        would_remove: Dict[str, frozenset] = {}
        active: Dict[str, frozenset] = {}
        for slot in self._slots:
            addr = ipaddress.ip_network(_net(self.policy.addresses[slot]))
            # unblock chỉ gỡ rule /32 của slot trong chain forward của enforcer
            would_remove[slot] = frozenset(
                r.key for r in rules
                if r.src == str(addr) and r.table == ENFORCER_TABLE and r.chain == ENFORCER_CHAIN)
            # bị hạn chế liên tục theo loại, kể cả rule unmanaged và rule /24 phủ slot (như RulesetChecker)
            active[slot] = frozenset(
                r.kind for r in rules if r.src is None or addr.subnet_of(ipaddress.ip_network(r.src))
            ) | frozenset(kind for net, kind in released if net is None or addr.subnet_of(net))
        return RuleLabel(registry_ok=True, managed=managed, would_remove=would_remove, active=active)
