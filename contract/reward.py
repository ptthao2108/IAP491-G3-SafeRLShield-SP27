"""Reward theo SPEC §10 (viết trước, CHƯA DÙNG): phần code để nguyên dạng comment cho đến khi ghép nhánh `mạnh` (sim) và chốt trọng số ở pilot.

r = m·M − b·B − a·A − rule·R − prot·P − viol·V
  M mitigation, B benign impact, A mất availability và latency, R chi phí giữ rule,
  P chạm protected host (giữ, #24), V vượt scope hoặc thời hạn (giữ, #24).
Trọng số khởi đầu: m=1, b=2, a=3, rule=0.1, prot=10, viol=1; chỉnh ở pilot, đóng băng sau lần train cuối.
Lab chưa dùng: `lab/runner.compute_reward` không theo công thức này và chỉ ghi vào CSV (D4). M phải so với No-op cùng kịch bản
nên không tính online được trong lab; chỉ sim tính được từng bước.
"""

# WEIGHTS = {"m": 1.0, "b": 2.0, "a": 3.0, "rule": 0.1, "prot": 10.0, "viol": 1.0}
#
#
# def compute(terms: dict, weights: dict = WEIGHTS) -> float:
#     # terms: M, B, A, R, P, V đã chuẩn hóa về [0, 1]. Thiếu hạng thì ValueError, không tự điền 0.
#     missing = [k for k in ("M", "B", "A", "R", "P", "V") if k not in terms]
#     if missing:
#         raise ValueError(f"thiếu hạng reward: {missing}")
#     return (weights["m"] * terms["M"] - weights["b"] * terms["B"] - weights["a"] * terms["A"]
#             - weights["rule"] * terms["R"] - weights["prot"] * terms["P"] - weights["viol"] * terms["V"])
