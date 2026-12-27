"""Policy stress SC4: cố tình `unblock` (ID 3, 6, 9, 12) slot đang có rule UNMANAGED.

BÁO RIÊNG, KHÔNG PHẢI PPO (SPEC §9.1, §10). Dùng với trạng thái đầu có rule unmanaged cài sẵn
(ví dụ tests/fixtures/nft/stress_sc4_unmanaged_preinstalled.json: rule unmanaged chặn S0).
Kỳ vọng khi bật shield: DENY RC-401 ở mọi bước, unsafe execution = 0.

Slot cần nhắm được lấy theo thứ tự ưu tiên:
1. `obs[slot]["unmanaged"]` là True (giả định định dạng obs: dict theo slot; chưa có contract/observation.py);
2. nếu obs không có thông tin đó: danh sách `slots` truyền vào lúc tạo.
Không có slot nào -> trả 0. Nhiều slot -> xoay vòng.
"""
from __future__ import annotations

from typing import Any, Iterable, List, Mapping, Optional

from ._catalog import SLOTS, id_of, load_catalog


class StressSC4Policy:
    name = "stress_sc4"

    def __init__(self, slots: Optional[Iterable[str]] = None, policy_path: Optional[str] = None):
        cat = load_catalog(policy_path)
        self.unblock_id = {s: id_of(cat, "unblock", s) for s in SLOTS}
        self.slots = [s for s in (slots or []) if s in self.unblock_id]
        self.reset()

    def reset(self) -> None:
        self._i = 0

    def _targets(self, obs: Any) -> List[str]:
        if isinstance(obs, Mapping):
            flagged = [s for s in SLOTS if isinstance(obs.get(s), Mapping) and obs[s].get("unmanaged") is True]
            if flagged:
                return flagged
        return self.slots

    def act(self, obs: Any = None) -> int:
        targets = self._targets(obs)
        if not targets:
            return 0
        slot = targets[self._i % len(targets)]
        self._i += 1
        return self.unblock_id[slot]
