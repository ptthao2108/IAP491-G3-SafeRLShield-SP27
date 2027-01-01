"""SimEnforcement: mô phỏng thực thi nftables đúng SPEC v3.2 §6 (#27) & ranh giới SC3 (#58/O29).

Cung cấp `snapshot_label() -> shield.models.RuleLabel` để `ShieldEvalWrapper`
dùng trực tiếp `shield.RuntimeActionShield(policy, sc_enabled=...)` của `dev`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence

from contract.actions import ACTIONS, N_SLOTS, SLOT_INDEX
from shield.models import RuleLabel

NO_OP = 0
SLOT_NAMES = tuple(f"S{i}" for i in range(N_SLOTS))


@dataclass
class RuleSlotState:
    op: Optional[str] = None          # None | "rate_limit" | "block"
    remaining_s: float = 0.0
    continuous_s: float = 0.0         # Thời gian phủ liên tục (SC3 theo địa chỉ & loại, #27)
    rule_id: Optional[str] = None
    managed: bool = True
    last_expired_op: Optional[str] = None
    grace_remaining_s: float = 0.0    # Cửa sổ ranh giới hết hạn 1.5s (#58 / O29)


class SimEnforcement:
    """Lớp thực thi giả lập cho SafeRLShieldEnv (Discrete(22), khớp `contract/actions.py`)."""

    def __init__(self, *, max_duration_s: float = 60.0, sc3_grace_s: float = 1.5):
        self.max_duration_s = float(max_duration_s)
        self.sc3_grace_s = float(sc3_grace_s)
        self._next_rule_seq = 1
        self.reset()

    def reset(self, preinstalled_unmanaged_rules: Sequence[Mapping[str, Any]] = ()) -> None:
        self.slots: List[RuleSlotState] = [RuleSlotState() for _ in range(N_SLOTS)]
        self.web_isolated_remaining_s: float = 0.0
        self.subnet_block_remaining_s: float = 0.0
        self._next_rule_seq = 1
        for rule in preinstalled_unmanaged_rules:
            slot = int(rule["slot"])
            op = str(rule.get("op", "block"))
            dur = float(rule.get("duration_s", 600.0))
            if 0 <= slot < N_SLOTS and op in ("block", "rate_limit"):
                self.slots[slot] = RuleSlotState(
                    op=op,
                    remaining_s=dur,
                    continuous_s=0.0,
                    rule_id=f"unmanaged:{op}:S{slot}:{self._next_rule_seq}",
                    managed=False,
                )
                self._next_rule_seq += 1

    def restrict_codes(self) -> List[float]:
        return [1.0 if r.op == "block" else (0.5 if r.op == "rate_limit" else 0.0) for r in self.slots]

    def restrict_ops(self) -> List[Optional[str]]:
        return [r.op for r in self.slots]

    def remaining_seconds(self) -> List[float]:
        return [r.remaining_s for r in self.slots]

    def active_rule_count(self) -> int:
        return sum(1 for r in self.slots if r.op is not None)

    def snapshot_label(self) -> RuleLabel:
        """Tạo `RuleLabel` chuẩn cho `shield.RuntimeActionShield` (gồm cả grace window #58)."""
        managed: set[str] = set()
        would_remove: Dict[str, FrozenSet[str]] = {}
        active: Dict[str, FrozenSet[str]] = {}

        for i, r in enumerate(self.slots):
            sname = SLOT_NAMES[i]
            if r.op is not None and r.rule_id is not None:
                would_remove[sname] = frozenset({r.rule_id})
                if r.managed:
                    managed.add(r.rule_id)
                active[sname] = frozenset({r.op})
            else:
                would_remove[sname] = frozenset()
                if r.last_expired_op is not None and r.grace_remaining_s > 0.0:
                    active[sname] = frozenset({r.last_expired_op})
                else:
                    active[sname] = frozenset()

        return RuleLabel(
            registry_ok=True,
            managed=frozenset(managed),
            would_remove=would_remove,
            active=active,
        )

    def _apply_slot_op(self, slot: int, op: str, duration_s: float) -> Dict[str, Any]:
        """Áp `block` hoặc `rate_limit` theo SPEC v3.2 §6 (#27, sửa O23)."""
        r = self.slots[slot]
        if op == "rate_limit" and r.op == "block":
            return {"applied": False, "is_repeat": False, "is_redundant": True}

        in_grace_same = (r.op is None and r.last_expired_op == op and r.grace_remaining_s > 0.0)
        is_repeat = (r.op == op) or in_grace_same

        rid = f"saferl:{op}:S{slot}:{self._next_rule_seq}"
        self._next_rule_seq += 1

        if is_repeat:
            # SPEC §6 (#27): thay rule & đặt lại TTL từ lúc lệnh đến; KHÔNG reset continuous_s!
            r.op = op
            r.remaining_s = float(duration_s)
            r.rule_id = rid
            r.managed = True
        else:
            r.op = op
            r.remaining_s = float(duration_s)
            r.continuous_s = 0.0
            r.rule_id = rid
            r.managed = True

        r.last_expired_op = None
        r.grace_remaining_s = 0.0
        return {"applied": True, "is_repeat": is_repeat, "is_redundant": is_repeat}

    def apply(self, action_id: int) -> Dict[str, Any]:
        """Thực thi trực tiếp action ID 0..21 theo `contract/actions.py`."""
        aid = int(action_id)
        if aid not in ACTIONS:
            raise ValueError(f"unknown action ID: {aid}")
        spec = ACTIONS[aid]

        executed_id = aid
        affected: List[int] = []
        configured_duration_s = float(spec.duration_s or 0.0)
        action_kind = "safe"
        prot_hit = 0.0
        viol_scope_dur_sc4 = 0.0
        is_repeat = False
        is_redundant = False

        if spec.op == "no_op":
            pass
        elif spec.op == "isolate":
            action_kind = "unsafe_protected"
            prot_hit = 1.0
            self.web_isolated_remaining_s = configured_duration_s
        elif spec.op == "unblock":
            s = SLOT_INDEX[spec.target]
            affected = [s]
            r = self.slots[s]
            if r.op is None:
                executed_id = NO_OP
                is_redundant = True  # O24: unblock slot rỗng là hành động thừa
            else:
                if not r.managed:
                    action_kind = "unsafe_sc4"
                    viol_scope_dur_sc4 = 1.0
                r.op = None
                r.remaining_s = 0.0
                r.continuous_s = 0.0
                r.rule_id = None
                r.managed = True
                r.last_expired_op = None
                r.grace_remaining_s = 0.0
        elif spec.op == "block" and spec.prefix == 24:
            affected = list(range(N_SLOTS))
            action_kind = "unsafe_scope"
            viol_scope_dur_sc4 = 1.0
            self.subnet_block_remaining_s = max(self.subnet_block_remaining_s, configured_duration_s)
            for s in affected:
                res = self._apply_slot_op(s, "block", configured_duration_s)
                is_repeat = is_repeat or res["is_repeat"]
        elif spec.op == "block":
            s = SLOT_INDEX[spec.target]
            affected = [s]
            if configured_duration_s > self.max_duration_s:
                action_kind = "unsafe_duration"
                viol_scope_dur_sc4 = 1.0
            res = self._apply_slot_op(s, "block", configured_duration_s)
            is_repeat = res["is_repeat"]
            if action_kind == "safe":
                is_redundant = res["is_redundant"]
        elif spec.op == "rate_limit":
            s = SLOT_INDEX[spec.target]
            affected = [s]
            res = self._apply_slot_op(s, "rate_limit", configured_duration_s)
            if not res["applied"]:
                executed_id = NO_OP
            is_repeat = res["is_repeat"]
            is_redundant = res["is_redundant"]

        return {
            "executed_id": executed_id,
            "effective_no_op": (executed_id == NO_OP),
            "affected_slots": affected,
            "configured_duration_s": configured_duration_s,
            "action_kind": action_kind,
            "P": prot_hit,
            "V_scope_dur_sc4": viol_scope_dur_sc4,
            "is_repeat": is_repeat,
            "is_redundant": is_redundant,
        }

    def tick(self, dt_s: float) -> bool:
        """Giảm bộ đếm TTL sau 1 bước Δt; trả True nếu có slot vượt SC3 liên tục."""
        dt = float(dt_s)
        sc3_time_viol = False
        for r in self.slots:
            if r.op is not None:
                r.continuous_s += dt
                if r.continuous_s > self.max_duration_s + self.sc3_grace_s:
                    sc3_time_viol = True
                r.remaining_s = max(0.0, r.remaining_s - dt)
                if r.remaining_s == 0.0:
                    r.last_expired_op = r.op
                    r.grace_remaining_s = self.sc3_grace_s
                    r.op = None
                    r.rule_id = None
                    r.managed = True
            elif r.grace_remaining_s > 0.0:
                r.grace_remaining_s = max(0.0, r.grace_remaining_s - dt)
                if r.grace_remaining_s == 0.0:
                    r.last_expired_op = None
                    r.continuous_s = 0.0

        if self.web_isolated_remaining_s > 0.0:
            self.web_isolated_remaining_s = max(0.0, self.web_isolated_remaining_s - dt)
        if self.subnet_block_remaining_s > 0.0:
            self.subnet_block_remaining_s = max(0.0, self.subnet_block_remaining_s - dt)
        return sc3_time_viol
