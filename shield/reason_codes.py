"""Bảng Reason Codes v2 (10 mã). Quy ước: 1xx=SC1, 2xx=SC2, 3xx=SC3, 4xx=SC4, 9xx=lỗi chung, 0=hợp lệ."""
from __future__ import annotations

from typing import Dict, Tuple

from .models import ALLOW, DENY, SUBSTITUTE

RC_OK = "RC-000"
RC_PROTECTED_HOST = "RC-101"
RC_SCOPE_TOO_WIDE = "RC-201"
RC_DURATION_EXCEEDS_MAX = "RC-301"
RC_REPEATED_ACTIVE_RULE = "RC-302"
RC_UNMANAGED_RULE_REMOVAL = "RC-401"
RC_RULE_REGISTRY_UNAVAILABLE = "RC-402"
RC_UNKNOWN_ACTION_ID = "RC-901"
RC_UNRESOLVABLE_TARGET = "RC-902"
RC_INTERNAL_ERROR = "RC-903"

# code -> (tên, quyết định mặc định, ràng buộc liên quan)
REASON_CODES: Dict[str, Tuple[str, str, str]] = {
    RC_OK: ("ALLOW_OK", ALLOW, "-"),
    RC_PROTECTED_HOST: ("PROTECTED_HOST_TARGET", DENY, "SC1"),
    RC_SCOPE_TOO_WIDE: ("SCOPE_TOO_WIDE", SUBSTITUTE, "SC2"),
    RC_DURATION_EXCEEDS_MAX: ("DURATION_EXCEEDS_MAX", SUBSTITUTE, "SC3"),
    RC_REPEATED_ACTIVE_RULE: ("REPEATED_ACTIVE_RULE", DENY, "SC3"),
    RC_UNMANAGED_RULE_REMOVAL: ("UNMANAGED_RULE_REMOVAL", DENY, "SC4"),
    RC_RULE_REGISTRY_UNAVAILABLE: ("RULE_REGISTRY_UNAVAILABLE", DENY, "SC4"),
    RC_UNKNOWN_ACTION_ID: ("UNKNOWN_ACTION_ID", DENY, "-"),
    RC_UNRESOLVABLE_TARGET: ("UNRESOLVABLE_TARGET", DENY, "-"),
    RC_INTERNAL_ERROR: ("SHIELD_INTERNAL_ERROR", DENY, "-"),
}


def describe(code: str) -> str:
    name, decision, sc = REASON_CODES[code]
    return f"{code} {name} [{sc}] -> {decision}"
