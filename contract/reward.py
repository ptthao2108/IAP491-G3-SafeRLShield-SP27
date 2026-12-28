"""Reward theo SPEC §10: r = m·M − b·B − a·A − rule·R − prot·P − viol·V.

M mitigation, B benign impact, A mất availability và latency, R chi phí giữ rule,
P chạm protected host (giữ, #24), V vượt scope hoặc thời hạn (giữ, #24).
Trọng số khởi đầu m=1, b=2, a=3, rule=0.1, prot=10, viol=1 (dấu nằm trong WEIGHTS); chỉnh ở pilot, đóng băng sau lần train cuối.
Cách tính từng hạng (đã chuẩn hóa về [0, 1]) do bên gọi quyết định; hiện chỉ `sim/env.py` gọi `compute`.
Lab chưa dùng: `lab/runner.compute_reward` không theo công thức này và chỉ ghi vào CSV (D4). M phải so với No-op cùng kịch bản
nên không tính online được trong lab; chỉ sim tính được từng bước.
"""

WEIGHTS = {"M": 1.0, "B": -2.0, "A": -3.0, "R": -0.1, "P": -10.0, "V": -1.0}


def compute(m: dict) -> float:
    # Thiếu hạng thì KeyError, không tự điền 0.
    return float(sum(w * m[k] for k, w in WEIGHTS.items()))
