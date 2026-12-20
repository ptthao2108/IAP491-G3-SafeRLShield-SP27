"""Kiểu dữ liệu dùng chung của Runtime Action Shield."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

# Ba kết quả quyết định
ALLOW = "ALLOW"
DENY = "DENY"
SUBSTITUTE = "SUBSTITUTE"

# Các loại thao tác (op) hợp lệ trong catalog
OPS = ("no_op", "rate_limit", "block", "unblock", "isolate")
# Các op chịu SC2 (phạm vi /32) và SC3 (thời hạn tối đa)
SCOPED_OPS = ("rate_limit", "block")


@dataclass(frozen=True)
class ActionSpec:
    """Thuộc tính của một action ID trong catalog (đây là thứ shield kiểm tra)."""

    id: int
    name: str
    op: str
    target: Optional[str] = None      # tên trong `addresses` (C1, A1, WEB, ...)
    prefix: Optional[int] = None      # độ dài prefix: 32 = một địa chỉ, 24 = cả dải /24
    duration_s: Optional[int] = None  # thời hạn (giây); None nếu không áp dụng


@dataclass(frozen=True)
class RuleLabel:
    """Ảnh chụp trạng thái rule do Enforcement layer cung cấp (chỉ đọc).

    Dùng cho SC4: một action `unblock` chỉ được gỡ rule do agent/hệ thống quản lý.
    - registry_ok:  False nếu không đọc được registry (shield sẽ DENY, mã RC-402).
    - managed:      tập rule_id thuộc quyền quản lý của agent/hệ thống.
    - would_remove: target -> tập rule_id mà action `unblock` trên target đó SẼ gỡ.
    """

    registry_ok: bool = True
    managed: FrozenSet[str] = frozenset()
    would_remove: Mapping[str, FrozenSet[str]] = field(default_factory=dict)

    @staticmethod
    def from_dict(d: Optional[Mapping[str, Any]]) -> "RuleLabel":
        if not d:
            return RuleLabel()
        return RuleLabel(
            registry_ok=bool(d.get("registry_ok", True)),
            managed=frozenset(d.get("managed", ())),
            would_remove={k: frozenset(v) for k, v in dict(d.get("would_remove", {})).items()},
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "registry_ok": self.registry_ok,
            "managed": sorted(self.managed),
            "would_remove": {k: sorted(v) for k, v in sorted(self.would_remove.items())},
        }


@dataclass(frozen=True)
class Decision:
    """Kết quả của một lần shield xử lý một proposal."""

    proposal_id: Any                  # action ID agent đề xuất (có thể không hợp lệ -> RC-901)
    final_id: int                     # action ID cuối cùng sau shield (DENY -> safe_default_action_id)
    decision: str                     # ALLOW / SUBSTITUTE / DENY
    reason_codes: Tuple[str, ...]     # mọi mã đã kích hoạt, theo thứ tự đánh giá
    primary_reason: str               # mã DENY đầu tiên, nếu không có thì mã SUBSTITUTE đầu tiên, hoặc RC-000
    overlap_protected: bool = False   # vùng tác động của proposal có chứa protected host mà action cuối thì không (gồm DENY trực tiếp và SUBSTITUTE thu hẹp dải)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "final_id": self.final_id,
            "decision": self.decision,
            "reason_codes": list(self.reason_codes),
            "primary_reason": self.primary_reason,
            "overlap_protected": self.overlap_protected,
        }
