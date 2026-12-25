"""Thăm dò ACK flood và Connection churn (nhiệm vụ 4f, 2026-12-25 đêm, agent research đề xuất): 1 lượt
ngắn mỗi loại, KHÔNG phải số RQ.

Mục đích: xem benign_lost_pct/benign_p95_ms và new_conn_rate/pkt_rate có đổi gì so với benign-only,
để quyết có đáng đo đầy đủ 3 vòng hay dừng ở đây.
KHÔNG nối traffic/attack_runner.py --type ack_flood/conn_churn vào ATTACKS chính thức của
scripts/baseline.py (đều là mở rộng OOD, SPEC §2, không dùng để trả lời RQ) — script này chỉ tạm thời
thêm phase vào ATTACKS trong tiến trình của chính nó, để dùng lại measure_phase() đã có test.

    python -m scripts.new_attacks_probe --kind ack_flood --rate 2000
    python -m scripts.new_attacks_probe --kind conn_churn --concurrency 100
"""

import argparse
import os
import sys
from datetime import datetime

import scripts.baseline as baseline

_orig_attack_args = baseline.attack_args


def _attack_args_with_new(kind, a):
    if kind not in ("ack_flood_probe", "conn_churn_probe"):
        return _orig_attack_args(kind, a)
    duration = a.attack_warmup + a.window + 2
    if kind == "ack_flood_probe":
        return ["python3", "-u", "/app/attack_runner.py", "--type", "ack_flood",
                "--duration", str(duration), "--target", baseline.WEB, "--rate", str(a.ack_rate)]
    return ["python3", "-u", "/app/attack_runner.py", "--type", "conn_churn",
            "--duration", str(duration), "--target", baseline.WEB, "--concurrency", str(a.churn_concurrency)]


baseline.attack_args = _attack_args_with_new


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--kind", required=True, choices=["ack_flood", "conn_churn"])
    p.add_argument("--window", type=int, default=30)
    p.add_argument("--warmup", type=int, default=10)
    p.add_argument("--attack-warmup", type=int, default=10)
    p.add_argument("--users", type=int, default=5)
    p.add_argument("--rate", dest="ack_rate", type=int, default=2000)
    p.add_argument("--concurrency", dest="churn_concurrency", type=int, default=100)
    p.add_argument("--dt", type=float, default=5.0)
    a = p.parse_args()
    a.ports, a.syn_rate, a.http_concurrency, a.attackers = "1-1000", 50, 25, ["attacker1"]

    phase = f"{a.kind}_probe"
    baseline.ATTACKS = baseline.ATTACKS + (phase,)
    if baseline.read_power() == "pin":
        p.error("máy đang chạy pin: cắm sạc rồi chạy lại")

    out_dir = os.path.join(baseline.ROOT, "results", "baseline",
                           datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{phase}")
    os.makedirs(out_dir)
    baseline.LOG_FILE = os.path.join(out_dir, "run.log")
    extra = f"rate={a.ack_rate}" if a.kind == "ack_flood" else f"concurrency={a.churn_concurrency}"
    baseline.log(f"== {datetime.now():%H:%M:%S} {phase} {extra}")
    result = baseline.run_phase(phase, a, out_dir, phase)
    baseline.log(__import__("json").dumps(result, ensure_ascii=False, indent=2))
    baseline.log(f"Đã ghi {out_dir}")


if __name__ == "__main__":
    main()
