"""Đo các mức SYN flood để kiểm lý do chọn 2000 (#67). Chạy từ thư mục gốc repo:

    python results/baseline/20261231_syn_levels/run_syn_levels.py

Cùng cấu hình episode với scripts/threshold_sweep.py (24 bước, tấn công từ bước 3, 70s), policy no_defense,
3 lượt mỗi mức, các mức xen kẽ. Chạy lại lệnh này thì bỏ qua lượt đã hợp lệ.
"""

import hashlib
import json
import os
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(OUT, "..", "..", "..")))
sys.stdout.reconfigure(encoding="utf-8")

from scripts import threshold_sweep as ts  # noqa: E402

LEVELS = ("500", "1000", "2000", "1000000")

CRITERIA = """Tiêu chí, ghi TRƯỚC episode đầu (2026-12-31). Đã xem số đo cũ (mục B, sweep 2026-12-27) trước khi ghi.
C1 đủ mạnh: tải slot attacker = max(obs_S2_pkt_rate, obs_S2_new_conn_rate) >= 0.8 (ngưỡng block của static, #56)
   ở mọi bước tấn công trừ bước tấn công đầu, ở cả 3 lượt của mức.
C2 giữ được chu kỳ: không bước nào có step_elapsed_s > 5.5, ở cả 3 lượt.
Báo thêm, không dùng để đạt hay không: kết nối/s của attacker, collect_ms, conntrack, p95 và lỗi của benign.
Gate cường độ (#35): p95 benign >= 400 ms hoặc availability < 0.95.
Cách dùng: 2000 đã chốt (#67) giữ nguyên nếu đạt C1 và C2; nếu không đạt thì báo lại, không tự đổi mức.
Câu trong docs về 1000 và các mức giữa được sửa theo số đo, kể cả khi số đo bác câu đó.
"""


def main() -> int:
    criteria = os.path.join(OUT, "tieu_chi.txt")
    if not os.path.exists(criteria):
        with open(criteria, "w", encoding="utf-8", newline="\n") as f:
            f.write(CRITERIA)
    print("tieu_chi.txt sha256", hashlib.sha256(open(criteria, "rb").read()).hexdigest(), flush=True)
    if ts.read_power() != "sac":
        print("Máy không cắm sạc: dừng.")
        return 2
    plan = ts._expand([{"group": "A", "scenario": "syn_flood", "level": level, "policy": "no_defense",
                        "attackers": ("attacker1",), "rate_limit_pps": None} for level in LEVELS], 3)
    index_path = os.path.join(OUT, "index.json")
    index = json.load(open(index_path, encoding="utf-8")) if os.path.exists(index_path) else []
    index = [e for e in index if e["valid"]]
    done = {e["tag"] for e in index}
    failures_in_row = 0
    for n, entry in enumerate(plan, 1):
        if entry["tag"] in done:
            continue
        result = ts.run_one(entry, OUT)
        index.append(result)
        ts.save_index(index_path, index)
        print(f"[{n}/{len(plan)}] {entry['tag']} valid={result['valid']} rc={result['returncode']} "
              f"{result['wall_s']}s", flush=True)
        failures_in_row = 0 if result["valid"] else failures_in_row + 1
        if failures_in_row >= 2:
            print("2 lượt liên tiếp không hợp lệ: dừng.")
            return 3
    print(f"xong: {sum(e['valid'] for e in index)}/{len(plan)} hợp lệ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
