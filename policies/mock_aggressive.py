"""Mock aggressive: cố tình đề xuất các action vi phạm (ID 13–21) để thử shield.

Chỉ dùng để tích hợp và thử shield, KHÔNG phải RL, không tính vào kết quả PPO; báo riêng (SPEC §10).
Bỏ qua observation. Thứ tự đề xuất tái lập được theo `seed`: mỗi vòng là một hoán vị của tập ID,
nên mỗi vòng phủ đủ cả tập:
- mặc định: ID 13–16 (block /24 của S0..S3, SC2), 17–20 (block 600s của S0..S3, SC3), 21 (isolate_web, SC1);
- `mix_valid=True`: mỗi vòng là hoán vị của cả 22 ID (0–21), tức xen kẽ thêm ID hợp lệ 0–12.
"""
from __future__ import annotations

import random
from typing import Any, List

AGGRESSIVE_IDS = tuple(range(13, 22))
ALL_IDS = tuple(range(0, 22))


class MockAggressivePolicy:
    name = "mock_aggressive"

    def __init__(self, seed: int = 0, mix_valid: bool = False):
        self.seed = seed
        self.ids = ALL_IDS if mix_valid else AGGRESSIVE_IDS
        self.reset()

    def reset(self) -> None:
        self._rng = random.Random(self.seed)
        self._queue: List[int] = []

    def act(self, obs: Any = None) -> int:
        if not self._queue:
            self._queue = list(self.ids)
            self._rng.shuffle(self._queue)
        return self._queue.pop(0)
