"""Đọc catalog action từ `config/policy.yaml` cho các policy (không import `shield/`).

Policy chỉ cần biết action ID nào ứng với (op, slot). Không đọc IP, không đọc topology.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional

import yaml

POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "policy.yaml")
SLOTS = ("S0", "S1", "S2", "S3")


def load_catalog(path: Optional[str] = None) -> Dict[int, Dict[str, Any]]:
    with open(path or POLICY_PATH, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    sp = data.get("shield_policy", data)
    return {int(a["id"]): dict(a) for a in sp["action_catalog"]}


def id_of(catalog: Dict[int, Dict[str, Any]], op: str, slot: str, prefix: int = 32, duration_s: Optional[int] = 60) -> int:
    """ID của action `op` lên `slot` với đúng prefix và thời hạn. Không có -> ValueError (không đoán)."""
    for aid, a in sorted(catalog.items()):
        if a.get("op") != op or a.get("target") != slot:
            continue
        if op == "unblock" or (a.get("prefix") == prefix and a.get("duration_s") == duration_s):
            return aid
    raise ValueError(f"catalog không có action {op} cho {slot} (/{prefix}, {duration_s}s)")
