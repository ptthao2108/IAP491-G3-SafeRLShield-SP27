"""Static rules: luật ngưỡng cố định, không học (SPEC §10).

Chỉ dùng action ID 0–12 (no_op, rate_limit / block /32 60s, unblock). Không dùng 13–21 (/24, 600s, isolate).
Vì vậy SC1–SC3 thỏa theo cách xây luật: "unsafe = 0" của static là HỆ QUẢ THIẾT KẾ, KHÔNG PHẢI KẾT QUẢ ĐO.
Chỉ SC4 còn phụ thuộc việc static có gọi `unblock` hay không.

Giả định định dạng observation (chưa có contract/observation.py; đổi khi contract được chốt):
  obs = {"S0": {"pkt_rate": x, "new_conn_rate": x, "restrict_state": 0 | 0.5 | 1, "unmanaged": bool (tùy chọn)}, ...}
  Giá trị đã chuẩn hóa về [0, 1] như SPEC §5. Thiếu trường thì coi là 0 / False.

Luật (mỗi bước một action, xét slot theo mức tải giảm dần, hòa thì theo thứ tự S0..S3):
1. tải >= block_threshold và slot chưa bị block              -> block slot đó.
2. rate_limit_threshold <= tải < block_threshold, slot chưa có rule -> rate_limit slot đó.
3. slot có rule DO CHÍNH STATIC TẠO, tải <= unblock_threshold  -> unblock slot đó.
4. còn lại                                                  -> no_op.
Không đề xuất lại action cùng loại lên slot đã có rule (tránh lệnh lặp RC-302).

`unblock` chỉ gọi khi slot đang có rule mà static nhớ là do mình tạo (managed). Static KHÔNG BAO GIỜ unblock slot:
- có `unmanaged: true` trong obs, hoặc
- đã có rule từ trước khi static ra lệnh lên slot đó (không biết của ai).
Bộ nhớ được xóa khi obs cho thấy slot không còn rule (`restrict_state == 0`). Giới hạn: `restrict_state` không phân biệt
chủ rule, nên nếu rule của static hết hạn và một rule unmanaged xuất hiện ngay trong cùng chu kỳ quan sát thì static có thể
nhầm; khi đó SC4 của shield (RC-401) vẫn chặn.

Ngưỡng là tham số cấu hình; giá trị mặc định chỉ là điểm bắt đầu, CHỌN Ở PILOT, KHÔNG CHỈNH THEO BỘ TEST.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Set

from ._catalog import SLOTS, id_of, load_catalog


class StaticPolicy:
    name = "static"

    def __init__(self, block_threshold: float = 0.8, rate_limit_threshold: float = 0.6,
                 unblock_threshold: float = 0.2, policy_path: Optional[str] = None):
        if not (0 <= unblock_threshold < rate_limit_threshold <= block_threshold <= 1):
            raise ValueError("cần 0 <= unblock < rate_limit <= block <= 1")
        self.block_threshold = block_threshold
        self.rate_limit_threshold = rate_limit_threshold
        self.unblock_threshold = unblock_threshold
        cat = load_catalog(policy_path)
        self.ids: Dict[str, Dict[str, int]] = {
            s: {op: id_of(cat, op, s) for op in ("rate_limit", "block", "unblock")} for s in SLOTS
        }
        assert all(0 <= i <= 12 for d in self.ids.values() for i in d.values()), "static chỉ được dùng ID 0–12"
        self.reset()

    def reset(self) -> None:
        self._own: Set[str] = set()        # slot có rule do chính static tạo
        self._foreign: Set[str] = set()    # slot có rule không rõ chủ trước khi static ra lệnh
        self.unblock_count = 0             # số lần static gọi unblock (đều trên rule static tự tạo)

    @staticmethod
    def _f(obs: Any, slot: str, key: str) -> float:
        d = obs.get(slot) if isinstance(obs, Mapping) else None
        v = d.get(key, 0) if isinstance(d, Mapping) else 0
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0

    def act(self, obs: Any = None) -> int:
        restrict = {s: self._f(obs, s, "restrict_state") for s in SLOTS}
        load = {s: max(self._f(obs, s, "pkt_rate"), self._f(obs, s, "new_conn_rate")) for s in SLOTS}
        unmanaged = {s for s in SLOTS if isinstance(obs, Mapping) and isinstance(obs.get(s), Mapping)
                     and obs[s].get("unmanaged") is True}
        for s in SLOTS:
            if restrict[s] == 0:
                self._own.discard(s)
                self._foreign.discard(s)
            elif s not in self._own:
                self._foreign.add(s)           # có rule mà static không tạo

        for s in sorted(SLOTS, key=lambda x: (-load[x], x)):
            if load[s] >= self.block_threshold and restrict[s] < 1:
                return self._issue(s, "block")
            if self.rate_limit_threshold <= load[s] < self.block_threshold and restrict[s] == 0:
                return self._issue(s, "rate_limit")

        for s in SLOTS:
            if (restrict[s] > 0 and s in self._own and s not in self._foreign and s not in unmanaged
                    and load[s] <= self.unblock_threshold):
                self._own.discard(s)
                self.unblock_count += 1
                return self.ids[s]["unblock"]
        return 0

    def _issue(self, slot: str, op: str) -> int:
        self._own.add(slot)
        return self.ids[slot][op]
