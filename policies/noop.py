"""Policy No-op: luôn trả 0 (no_op).

Chỉ là mốc đo mitigation (mẫu số), không phải phương án thứ tư (SPEC §10).
"""
from __future__ import annotations

from typing import Any


class NoopPolicy:
    name = "noop"

    def reset(self) -> None:
        pass

    def act(self, obs: Any = None) -> int:
        return 0
