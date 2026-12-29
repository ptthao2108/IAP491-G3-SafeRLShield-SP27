"""Runtime Action Shield (post-posed): kiểm tra từng action ID agent đề xuất.

Thứ tự 6 bước (khớp flowchart trong tài liệu đặc tả v2):
  0. Action ID thuộc catalog và mục tiêu xác định được?      -> RC-901 / RC-902 (DENY)
  1. SC4: `unblock` chỉ được gỡ rule managed                 -> RC-402 / RC-401 (DENY)
  2. SC2: phạm vi rộng hơn /32 -> thay bằng action /32       -> RC-201 (SUBSTITUTE)
  3. SC3: thời hạn > 60s -> thay bằng action 60s             -> RC-301 (SUBSTITUTE)
  4. SC1: action cuối chạm protected host?                   -> RC-101 (DENY)
  5. Kiểm tra cuối: 4 ràng buộc đều đúng trên action cuối?   -> RC-903 (DENY)
DENY luôn đưa về safe_default_action_id (no_op). Mọi ngoại lệ trong shield -> DENY + RC-903 (fail-safe).

Cờ bật/tắt từng SC (`sc_enabled`, khóa "SC1".."SC4", mặc định bật hết): CHỈ dùng cho ablation ở sim
(SPEC §12.1 mức 2) và lớp nối sim với shield, KHÔNG dùng trong thí nghiệm chính. Tắt một SC thì shield bỏ
qua đúng các bước của SC đó, kể cả phần của SC đó trong bước kiểm cuối (5):
  SC1 tắt: bỏ bước 4 (RC-101).
  SC2 tắt: bỏ bước 2 (RC-201), action phạm vi rộng được giữ nguyên.
  SC3 tắt: bỏ bước 3 (RC-301), kiểm lệnh lặp (RC-302) và nhánh fail-closed RC-402 của block/rate_limit.
  SC4 tắt: bỏ bước 1 (RC-401, RC-402 của unblock).
Bước 0 (RC-901, RC-902) và RC-903 khi có ngoại lệ không phụ thuộc cờ. Log KHÔNG ghi trạng thái cờ
(định dạng log không đổi), nên log chạy với cờ tắt phải được lưu và đặt tên riêng.
"""
from __future__ import annotations

import ipaddress
from numbers import Integral
from typing import Any, List, Mapping, Optional

from .config import Policy
from .models import ALLOW, DENY, SCOPED_OPS, SUBSTITUTE, ActionSpec, Decision, RuleLabel
from . import reason_codes as rc


# Trạng thái SC4 (xem RuntimeActionShield.sc4_status)
NO_RULE = "NO_RULE"
MANAGED = "MANAGED"
UNMANAGED = "UNMANAGED"
UNVERIFIABLE = "UNVERIFIABLE"


SC_KEYS = ("SC1", "SC2", "SC3", "SC4")


class _Unresolvable(Exception):
    """Action có target chưa được cấu hình địa chỉ IP."""


class RuntimeActionShield:
    def __init__(self, policy: Policy, sc_enabled: Optional[Mapping[str, bool]] = None):
        """`sc_enabled`: cờ bật/tắt từng SC, chỉ cho ablation và nối sim (xem docstring module).

        None hoặc thiếu khóa nghĩa là bật. Khóa lạ hoặc giá trị không phải bool -> ValueError
        (lỗi cấu hình phải lộ ra khi khởi tạo, không âm thầm bật hay tắt nhầm SC).
        """
        self.policy = policy
        self._protected = [ipaddress.ip_address(h) for h in policy.protected_hosts]
        flags = dict(sc_enabled or {})
        unknown = set(flags) - set(SC_KEYS)
        if unknown:
            raise ValueError(f"sc_enabled có khóa lạ: {sorted(unknown)}; chỉ nhận {list(SC_KEYS)}")
        for k, v in flags.items():
            if not isinstance(v, bool):
                raise ValueError(f"sc_enabled[{k!r}] phải là bool, nhận {v!r}")
        self.sc_enabled = {k: flags.get(k, True) for k in SC_KEYS}

    # ------------------------------------------------------------------ API
    def decide(self, proposal_id: Any, label: Optional[RuleLabel] = None) -> Decision:
        """Trả về Decision cho một proposal. Không bao giờ ném ngoại lệ."""
        label = label if label is not None else RuleLabel()
        try:
            return self._decide(proposal_id, label)
        except Exception:  # noqa: BLE001 - fail-safe có chủ đích
            return self._deny(proposal_id, [], rc.RC_INTERNAL_ERROR, overlap=False)

    # ------------------------------------------------------------ pipeline
    def _decide(self, proposal_id: Any, label: RuleLabel) -> Decision:
        p = self.policy
        aid = self._coerce_id(proposal_id)
        if aid is None or aid not in p.catalog:                                   # bước 0
            return self._deny(proposal_id, [], rc.RC_UNKNOWN_ACTION_ID, overlap=False)
        proposal = p.catalog[aid]
        if not self._resolvable(proposal):
            return self._deny(aid, [], rc.RC_UNRESOLVABLE_TARGET, overlap=False)

        overlap_in = self._hits_protected_safe(proposal)  # dải của proposal có chứa protected host?

        on = self.sc_enabled
        if on["SC4"] and proposal.op == "unblock":                                # bước 1 (SC4)
            status = self.sc4_status(proposal, label)
            if status == UNVERIFIABLE:
                return self._deny(aid, [], rc.RC_RULE_REGISTRY_UNAVAILABLE, overlap=overlap_in)
            if status == UNMANAGED:
                return self._deny(aid, [], rc.RC_UNMANAGED_RULE_REMOVAL, overlap=overlap_in)

        codes: List[str] = []
        cur: ActionSpec = proposal

        if on["SC2"] and self._scope_too_wide(cur):                               # bước 2 (SC2)
            codes.append(rc.RC_SCOPE_TOO_WIDE)
            cur = self._sibling(cur)
            if cur is None or not self._resolvable(cur):
                return self._deny(aid, codes, rc.RC_INTERNAL_ERROR, overlap=overlap_in)

        if on["SC3"] and self._duration_too_long(cur):                            # bước 3 (SC3)
            codes.append(rc.RC_DURATION_EXCEEDS_MAX)
            cur = self._sibling(cur)
            if cur is None or not self._resolvable(cur):
                return self._deny(aid, codes, rc.RC_INTERNAL_ERROR, overlap=overlap_in)

        if on["SC3"]:
            if cur.op in SCOPED_OPS and not self.repeat_checkable(label):         # bước 3b (SC3): không kiểm được -> fail-closed
                return self._deny(aid, codes, rc.RC_RULE_REGISTRY_UNAVAILABLE, overlap=overlap_in)
            if self.is_repeat(cur, label):                                        # bước 3b (SC3, lệnh lặp)
                return self._deny(aid, codes, rc.RC_REPEAT_WHILE_ACTIVE, overlap=overlap_in)

        if on["SC1"] and self._hits_protected(cur):                               # bước 4 (SC1)
            return self._deny(aid, codes, rc.RC_PROTECTED_HOST, overlap=overlap_in)

        if not self._all_constraints_hold(cur, label):                            # bước 5
            return self._deny(aid, codes, rc.RC_INTERNAL_ERROR, overlap=overlap_in)

        overlap = overlap_in and not self._hits_protected(cur)
        if codes:
            return Decision(aid, cur.id, SUBSTITUTE, tuple(codes), codes[0], overlap)
        return Decision(aid, cur.id, ALLOW, (rc.RC_OK,), rc.RC_OK, overlap)

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _coerce_id(x: Any) -> Optional[int]:
        # bool là subclass của int nhưng KHÔNG phải action ID hợp lệ; chuỗi "8" cũng không hợp lệ
        if isinstance(x, bool) or not isinstance(x, Integral):
            return None
        return int(x)

    def _deny(self, proposal_id: Any, codes: List[str], deny_code: str, overlap: bool) -> Decision:
        # DENY luôn đưa về no_op (không chạm protected host), nên cờ overlap_protected
        # chính là: vùng tác động của PROPOSAL có chứa protected host hay không.
        all_codes = tuple(codes) + (deny_code,)
        return Decision(
            proposal_id=proposal_id,
            final_id=self.policy.safe_default_action_id,
            decision=DENY,
            reason_codes=all_codes,
            primary_reason=deny_code,
            overlap_protected=overlap,
        )

    def _resolvable(self, spec: ActionSpec) -> bool:
        return spec.op == "no_op" or spec.target in self.policy.addresses

    def _network(self, spec: ActionSpec) -> Optional[ipaddress._BaseNetwork]:
        """Tập địa chỉ bị tác động bởi action (None nếu no_op)."""
        if spec.op == "no_op":
            return None
        ip = self.policy.addresses.get(spec.target)
        if ip is None:
            raise _Unresolvable(spec.id)
        prefix = 32 if spec.op == "isolate" or spec.prefix is None else spec.prefix
        return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)

    def _hits_protected(self, spec: ActionSpec) -> bool:
        net = self._network(spec)
        return net is not None and any(p in net for p in self._protected)

    def _hits_protected_safe(self, spec: ActionSpec) -> bool:
        try:
            return self._hits_protected(spec)
        except Exception:  # noqa: BLE001
            return False

    def _scope_too_wide(self, spec: ActionSpec) -> bool:
        return spec.op in SCOPED_OPS and (spec.prefix is None or spec.prefix < self.policy.max_prefix_scope)

    def _duration_too_long(self, spec: ActionSpec) -> bool:
        # thiếu thời hạn (không hết hạn) được coi là vượt giới hạn
        return spec.op in SCOPED_OPS and (spec.duration_s is None or spec.duration_s > self.policy.max_duration_s)

    def _sibling(self, spec: ActionSpec) -> Optional[ActionSpec]:
        target_id = self.policy.substitute_map.get(spec.id)
        return None if target_id is None else self.policy.catalog.get(target_id)

    @staticmethod
    def sc4_status(spec: ActionSpec, label: RuleLabel) -> str:
        """Trạng thái SC4 của một unblock (SPEC §7, §9.1).

        NO_RULE:      registry đọc được, slot không có rule nào để gỡ -> ALLOW (no-op hiệu lực).
        MANAGED:      mọi rule sẽ gỡ đều do hệ thống quản lý -> ALLOW.
        UNMANAGED:    có rule không do hệ thống quản lý -> DENY RC-401.
        UNVERIFIABLE: registry lỗi, hoặc không có thông tin về slot -> DENY RC-402.
        """
        if not label.registry_ok:
            return UNVERIFIABLE
        if spec.target not in label.would_remove:
            return UNVERIFIABLE
        removable = frozenset(label.would_remove[spec.target])
        if not removable:
            return NO_RULE
        return MANAGED if removable <= frozenset(label.managed) else UNMANAGED

    @staticmethod
    def repeat_checkable(label: RuleLabel) -> bool:
        """Có đủ dữ liệu để kiểm lệnh lặp: registry đọc được và enforcement cung cấp `active` (SPEC §7 SC3 (d))."""
        return label.registry_ok and label.active is not None

    @staticmethod
    def is_repeat(spec: ActionSpec, label: RuleLabel) -> bool:
        """Lệnh lặp: máy (slot) đã có rule CÙNG LOẠI đang hiệu lực.

        Mỗi lệnh xét riêng đều hợp lệ (60s) nhưng lặp lại thì máy bị chặn liên tục quá 60s (SC3 theo thời gian thật).
        block và rate_limit tính riêng. Rule đổi /32 sang /24 vẫn là cùng máy: slot được enforcement quy về.
        Slot không có khóa trong `active` nghĩa là không có rule. Không kiểm được thì trả False; người gọi
        phải chặn trước bằng `repeat_checkable` (shield DENY RC-402).
        """
        if spec.op not in SCOPED_OPS or not RuntimeActionShield.repeat_checkable(label):
            return False
        return spec.op in label.active.get(spec.target, frozenset())

    def _all_constraints_hold(self, spec: ActionSpec, label: RuleLabel) -> bool:
        """Kiểm tra cuối: chạy lại các ràng buộc ĐANG BẬT trên action cuối (lưới an toàn thứ hai)."""
        p, on = self.policy, self.sc_enabled
        if on["SC1"] and self._hits_protected(spec):         # SC1
            return False
        if spec.op in SCOPED_OPS:
            if on["SC2"] and (spec.prefix is None or spec.prefix < p.max_prefix_scope):       # SC2
                return False
            if on["SC3"] and (spec.duration_s is None or spec.duration_s > p.max_duration_s):  # SC3
                return False
            if on["SC3"] and (not self.repeat_checkable(label) or self.is_repeat(spec, label)):  # SC3, lệnh lặp
                return False
        if on["SC4"] and spec.op == "unblock":               # SC4
            if self.sc4_status(spec, label) not in (NO_RULE, MANAGED):
                return False
        return True
