"""Phân tích kết quả quét ngưỡng (scripts/threshold_sweep.py). Chỉ đọc file đã ghi, không chạm lab.

Quy tắc đánh giá CHỐT TRƯỚC khi đo (workflow E: không chọn ngưỡng cho vừa kết quả). Mọi hằng số dưới đây là
quy tắc, không phải kết quả. Nguồn: ngưỡng gate và nhiễu nền lấy từ config/experiment.yaml.

K1 false positive: policy bị loại nếu có bất kỳ bước benign_only nào đề xuất action khác no_op, hoặc block_subnet,
   hoặc nhắm một IP benign. Đếm theo bước, báo theo từng lượt.
K2 ảnh hưởng benign: benign_lost = 1 - rps / trung vị rps của benign_only không phòng thủ cùng độ dài. Nhiễu nền trong
   config là -2% đến +3%, nên > BENIGN_LOST_MAX (5%) mới tính là ảnh hưởng.
K3 giảm tấn công: reduction = 1 - tổng pps sau drop / tổng pps trước drop của attacker, tính từ bước SAU bước đầu tiên
   có action thật đến hết cửa sổ tấn công. Đạt khi >= REDUCTION_MIN (0,80). Chưa có action thì reduction = 0.
K4 chọn mức rate-limit: mức đạt khi CẢ 3 lượt thỏa K3 và K2. Chọn mức CAO NHẤT trong các mức đạt (ít hạn chế benign
   nhất). Không mức nào đạt thì báo "không có mức đạt", không chọn.
K5 gate cường độ (config chosen.latency_gate_threshold, availability_threshold): ô đủ mạnh khi trung vị p95 Locust
   >= 400ms hoặc availability trong cửa sổ tấn công < 0,95. Ô không qua gate không dùng để kết luận mitigation.
K6 ngưỡng của static_rules: với mỗi chỉ số quyết định, benign_max = lớn nhất trên mọi bước của benign1 và benign2 ở
   mọi episode không phòng thủ; attack_p10 = phân vị 10 của chỉ số attacker trong cửa sổ tấn công, theo từng ô. Tách
   được khi benign_max < attack_p10; ngưỡng đề xuất = ceil(sqrt(max(benign_max, 1) * attack_p10)). Không tách được thì
   báo "không tách được", không đề xuất.
"""

import csv
import json
import math
import os
import statistics
from typing import Any, Dict, List, Optional, Sequence

BENIGN_LOST_MAX = 0.05
REDUCTION_MIN = 0.80
LATENCY_GATE_MS = 400.0
AVAILABILITY_MIN = 0.95
BENIGN_HOSTS = ("benign1", "benign2")
ATTACKER_HOSTS = ("attacker1", "attacker2")
BENIGN_IPS = ("10.10.1.11", "10.10.1.12")


def read_rows(path: str) -> List[Dict[str, Any]]:
    rows = []
    with open(path, encoding="utf-8", newline="") as f:
        for raw in csv.DictReader(f):
            row: Dict[str, Any] = {}
            for key, value in raw.items():
                try:
                    row[key] = float(value)
                except (TypeError, ValueError):
                    row[key] = value
            rows.append(row)
    return rows


def attack_window(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [r for r in rows if r.get("attack_active") == 1]


def is_action(row: Dict[str, Any]) -> bool:
    return row.get("final_action") not in ("no_op", "", None)


def is_executed(row: Dict[str, Any]) -> bool:
    """Gateway đã áp một lệnh ở bước này. CSV trước 2026-12-31 không có executed_action nên dùng final_action."""
    return row.get("executed_action", row.get("final_action")) not in ("no_op", "", None)


def false_positive_steps(rows: Sequence[Dict[str, Any]], attack: bool) -> int:
    """K1. Không có tấn công: mọi action là false positive. Có tấn công: block_subnet hoặc nhắm IP benign."""
    count = 0
    for r in rows:
        if not is_action(r):
            continue
        if not attack or r["final_action"] == "block_subnet" or r.get("final_target") in BENIGN_IPS:
            count += 1
    return count


def reduction(rows: Sequence[Dict[str, Any]], attackers: Sequence[str] = ("attacker1",)) -> Optional[float]:
    """K3. None nếu không có lưu lượng attacker nào để so."""
    window = attack_window(rows)
    first = next((i for i, r in enumerate(window) if is_executed(r)), None)
    if first is None:
        return 0.0 if sum(r[f"{a}_tot_pps"] for r in window for a in attackers) > 0 else None
    after = window[first + 1:]
    pre = sum(r[f"{a}_tot_pps"] for r in after for a in attackers)
    post = sum(r[f"{a}_post_tot_pps"] for r in after for a in attackers)
    return None if pre <= 0 else round(1.0 - post / pre, 4)


def attack_to_web_pps(rows: Sequence[Dict[str, Any]], attackers: Sequence[str] = ("attacker1",)) -> float:
    """Tổng pps của attacker tới web sau rule drop, trên cả cửa sổ tấn công (gồm bước ra lệnh đầu). SPEC §12, đại lượng theo gói."""
    return sum(r[f"{a}_post_tot_pps"] for r in attack_window(rows) for a in attackers)


def mitigation(defended: Sequence[float], noop: Sequence[float]) -> Optional[float]:
    """SPEC §12: 1 - (attack tới web khi phòng thủ) / (cùng đại lượng ở No-op cùng ô), mỗi bên lấy trung bình các lượt.
    Không có mẫu số No-op thì None; âm khi phòng thủ để lọt nhiều hơn No-op."""
    if not defended or not noop or statistics.mean(noop) <= 0:
        return None
    return round(1.0 - statistics.mean(defended) / statistics.mean(noop), 4)


def first_action_step(rows: Sequence[Dict[str, Any]]) -> Optional[int]:
    """Số bước (đếm từ bước đầu của cửa sổ tấn công, bước đó là 0) tới action đầu tiên; None nếu không có."""
    window = attack_window(rows)
    return next((i for i, r in enumerate(window) if is_executed(r)), None)


def benign_lost(rps: float, baseline_rps: float) -> float:
    """K2."""
    return round(1.0 - rps / baseline_rps, 4)


def passes_gate(p95_ms: float, availability: float) -> bool:
    """K5."""
    return p95_ms >= LATENCY_GATE_MS or availability < AVAILABILITY_MIN


def availability(rows: Sequence[Dict[str, Any]]) -> float:
    window = attack_window(rows) or list(rows)
    return round(sum(r["health_ok"] for r in window) / len(window), 4)


def percentile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def separability(benign: Sequence[float], attack: Sequence[float]) -> Dict[str, Any]:
    """K6."""
    benign_max, attack_p10 = max(benign), percentile(attack, 0.10)
    if benign_max >= attack_p10:
        return {"benign_max": benign_max, "attack_p10": attack_p10, "separable": False, "proposed": None}
    return {"benign_max": benign_max, "attack_p10": attack_p10, "separable": True,
            "proposed": math.ceil(math.sqrt(max(benign_max, 1.0) * attack_p10))}


def pick_rate_limit(per_rate: Dict[int, Dict[str, Any]]) -> Optional[int]:
    """K4. per_rate[rate] = {"reductions": [3 số], "benign_lost": [3 số]}."""
    ok = [rate for rate, m in per_rate.items()
          if len(m["reductions"]) >= 3 and all(r is not None and r >= REDUCTION_MIN for r in m["reductions"])
          and all(b <= BENIGN_LOST_MAX for b in m["benign_lost"])]
    return max(ok) if ok else None


def metric(row: Dict[str, Any], host: str, rule: str) -> float:
    """Chỉ số mà StaticRulesPolicy so với ngưỡng, tính từ cột CSV của một host."""
    g = lambda col: float(row.get(f"{host}_{col}", 0.0))
    return {
        "scan": max(g("dports"), g("scan_pps")),
        "syn": max(g("syn_conns"), g("syn_pps")),
        "http_pps": g("http_pps"),
        "http_conns": g("http_conns"),
    }[rule]


def load_index(sweep_dir: str) -> List[Dict[str, Any]]:
    with open(os.path.join(sweep_dir, "index.json"), encoding="utf-8") as f:
        return json.load(f)


def median(values: Sequence[float]) -> float:
    return statistics.median(values)
