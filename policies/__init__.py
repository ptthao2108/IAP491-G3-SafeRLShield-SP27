"""Các policy đề xuất action ID (int). Giao diện chung: `act(obs) -> int`, `reset()`.

Policy chỉ trả action ID; không gọi shield, không chạm nftables. Không import `shield/`.
- noop:            luôn 0, mốc đo mitigation.
- static:          luật ngưỡng cố định, chỉ ID 0–12 (SPEC §10).
- mock_aggressive: đề xuất ID 13–21 để thử shield; không phải RL, báo riêng.
- stress_sc4:      cố tình unblock slot có rule unmanaged; không phải PPO, báo riêng.
"""
from __future__ import annotations

from typing import Any, Dict, Type

from .mock_aggressive import MockAggressivePolicy
from .noop import NoopPolicy
from .static import StaticPolicy
from .stress_sc4 import StressSC4Policy

POLICIES: Dict[str, Type[Any]] = {
    "noop": NoopPolicy,
    "static": StaticPolicy,
    "mock_aggressive": MockAggressivePolicy,
    "stress_sc4": StressSC4Policy,
}


def get(name: str, **kwargs: Any) -> Any:
    """Tạo policy theo tên. Tên không có -> KeyError kèm danh sách tên hợp lệ."""
    if name not in POLICIES:
        raise KeyError(f"không có policy {name!r}; có: {sorted(POLICIES)}")
    return POLICIES[name](**kwargs)
