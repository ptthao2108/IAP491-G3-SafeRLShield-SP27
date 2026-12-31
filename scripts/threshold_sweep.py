"""Quét ngưỡng trên lab qua `python -m lab.runner` (cần Docker lab đang chạy, cắm sạc).

    python -m scripts.threshold_sweep --reps 3              # chạy toàn bộ ma trận, 3 lượt mỗi ô
    python -m scripts.threshold_sweep --resume <thư mục>    # chạy tiếp, bỏ qua episode đã xong

Ma trận (mỗi ô lặp --reps lần, các lượt xen kẽ nhau để trôi theo thời gian không dồn vào một ô):
  A. no_defense:   benign_only; port_scan 1-1000; syn_flood 500/2000/1000000; http_flood 100/200/400;
                   http_flood 2 attacker (100 luồng mỗi IP)   -> quan sát traffic thật của benign và attacker
  B. static_rules, ppo_mock: cùng các ô của A                 -> tác động khi policy hành động thật
  C. static_rules, http_flood 200 luồng, rate_limit_pps 50/100/150/300/500   -> quét mức rate-limit
  D. (--probe) rate_limit_probe, http_flood 200 luồng, rate_limit_pps 50/100/150/300/500 + benign_only -> đo mức rate-limit thật

Episode rút ngắn còn STEPS bước (SPEC §5 là 200): để chọn ngưỡng, không phải số RQ. Quy tắc đánh giá ở
scripts/threshold_analysis.py (docstring), được ghi ra `tieu_chi.txt` kèm sha256 TRƯỚC episode đầu tiên.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import zlib
from datetime import datetime
from typing import Any, Dict, List, Optional

from lab.run_names import episode_taken, next_free
from scripts import threshold_analysis as ta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STEPS = 24
ATTACK_START_STEP = 3
ATTACK_DURATION_S = 70
EPISODE_TIMEOUT_S = 900
SCENARIO_LEVELS = [
    ("benign_only", None, ("attacker1",)),
    ("port_scan", "1-1000", ("attacker1",)),
    ("syn_flood", "500", ("attacker1",)),
    ("syn_flood", "2000", ("attacker1",)),
    ("syn_flood", "1000000", ("attacker1",)),
    ("http_flood", "100", ("attacker1",)),
    ("http_flood", "200", ("attacker1",)),
    ("http_flood", "400", ("attacker1",)),
    ("http_flood", "100", ("attacker1", "attacker2")),  # 100 luồng mỗi IP, tổng 200
]
RATE_SWEEP = (50, 100, 150, 300, 500)
PROBE_NOTE = """Bổ sung tiêu chí, chốt TRƯỚC episode đầu của đợt D (đo mức rate-limit thật).
Lý do: ở nhóm C, static_rules block attacker (luật SYN) nên mức rate không được thử trên attacker.
Policy rate_limit_probe: mỗi bước lấy IP có http_pps cao nhất; nếu >= 200 và IP chưa có rule rate_limit/block_ip
thì rate_limit IP đó với mức đang quét, ttl mặc định của policy (POLICY_TTL_S: 30 trước 2026-12-26, 60 sau); ngược lại no_op; không bao giờ block. 200 là ngưỡng K6 cho ô
http_flood 200 luồng (benign max 21,7; attacker p10 1838,7).
Ô đo: http_flood 200 luồng, mức 50/100/150/300/500, 3 lượt mỗi mức; benign_only 3 lượt ở mức 150.
Đánh giá giữ nguyên K2, K3, K4: reduction >= 0,80 và benign_lost <= 0,05; chọn mức cao nhất mà cả 3 lượt đạt,
không có thì không chọn. K1 cho policy này: benign_only phải có 0 action.

Bổ sung 2, chốt TRƯỚC episode đầu: mitigation theo SPEC §12 = 1 - (request từ IP attacker tới web trong access log khi
phòng thủ) / (cùng đại lượng ở episode No-op cùng ô, trung bình các lượt); báo thêm theo gói (counter sau drop). Tính trên
cả cửa sổ tấn công, gồm bước ra lệnh đầu. Mẫu số là 3 episode No-op http_flood 200 luồng chạy trong cùng đợt, cùng seed theo
lượt. Ngưỡng đạt chưa chốt (0,80 không có nguồn): chỉ báo số, không phán đạt hay không đạt mitigation. K3 gốc vẫn tính để đối chiếu.
"""


def _expand(combos: List[Dict[str, Any]], reps: int) -> List[Dict[str, Any]]:
    plan = []
    for rep in range(1, reps + 1):
        for combo in combos:
            two = "_2att" if len(combo["attackers"]) == 2 else ""
            rl = f"_rl{combo['rate_limit_pps']}" if combo["rate_limit_pps"] else ""
            ttl = f"_ttl{combo['ttl']}" if combo.get("ttl") else ""
            tag = f"{combo['group']}_{combo['scenario']}_{combo['level'] or 'na'}{two}_{combo['policy']}{rl}{ttl}_r{rep}"
            # Cùng ô (kịch bản, cường độ, số attacker) và cùng lượt thì cùng seed, để No-op là mẫu số của mitigation (SPEC §12).
            seed = zlib.crc32(f"{combo['scenario']}|{combo['level']}|{len(combo['attackers'])}|{rep}".encode())
            plan.append({**combo, "rep": rep, "tag": tag, "seed": seed})
    return plan


def build_probe_plan(reps: int) -> List[Dict[str, Any]]:
    combos = [{"group": "D", "scenario": "http_flood", "level": "200", "policy": "rate_limit_probe",
               "attackers": ("attacker1",), "rate_limit_pps": rate} for rate in RATE_SWEEP]
    combos.append({"group": "D", "scenario": "benign_only", "level": None, "policy": "rate_limit_probe",
                   "attackers": ("attacker1",), "rate_limit_pps": 150})
    # No-op cùng ô và cùng seed: mẫu số của mitigation SPEC §12, chạy trong cùng đợt để không lệch theo giờ
    combos.append({"group": "A", "scenario": "http_flood", "level": "200", "policy": "no_defense",
                   "attackers": ("attacker1",), "rate_limit_pps": None})
    return _expand(combos, reps)


TTL_NOTE = """Đợt đo TTL, chốt TRƯỚC episode đầu.
Câu hỏi: khoảng hở khi luật hết hạn chiếm bao nhiêu trong phần thiếu của mitigation.
Cách đo: rate_limit_probe ở mức 150 pps, TTL 30s so với 60s, 3 lượt mỗi bên; 3 episode No-op http_flood 200 luồng cùng đợt
làm mẫu số, cùng seed theo lượt. 60s là mức tối đa của SC3 (dự kiến, #3 chưa chốt): không đo trên 60s.
Đại lượng: mitigation SPEC §12 theo request từ access log, cả cửa sổ tấn công, báo thêm theo gói.
Giới hạn đã biết: cửa sổ tấn công 70s (14 bước) nên TTL 60s chỉ còn một khoảng hở cuối cửa sổ; thời lượng tấn công chính
thức chưa có trong SPEC. Ngưỡng 0,80 không có nguồn: không phán đạt hay không đạt, chỉ báo hiệu của hai TTL.
"""


def build_ttl_plan(reps: int) -> List[Dict[str, Any]]:
    base = {"scenario": "http_flood", "level": "200", "attackers": ("attacker1",)}
    combos = [{**base, "group": "A", "policy": "no_defense", "rate_limit_pps": None},
              {**base, "group": "D", "policy": "rate_limit_probe", "rate_limit_pps": 150, "ttl": 30},
              {**base, "group": "D", "policy": "rate_limit_probe", "rate_limit_pps": 150, "ttl": 60}]
    return _expand(combos, reps)


def build_plan(reps: int) -> List[Dict[str, Any]]:
    combos: List[Dict[str, Any]] = []
    for policy, group in (("no_defense", "A"), ("static_rules", "B"), ("ppo_mock", "B")):
        for scenario, level, attackers in SCENARIO_LEVELS:
            combos.append({"group": group, "scenario": scenario, "level": level, "policy": policy,
                           "attackers": attackers, "rate_limit_pps": None})
    for rate in RATE_SWEEP:
        combos.append({"group": "C", "scenario": "http_flood", "level": "200", "policy": "static_rules",
                       "attackers": ("attacker1",), "rate_limit_pps": rate})
    return _expand(combos, reps)


def build_command(entry: Dict[str, Any], out_dir: str) -> List[str]:
    cmd = [sys.executable, "-m", "lab.runner", "--scenario", entry["scenario"], "--policy", entry["policy"],
           "--steps", str(STEPS), "--attack-start-step", str(ATTACK_START_STEP),
           "--attack-duration", str(ATTACK_DURATION_S), "--tag", entry["tag"], "--out-dir", out_dir,
           "--attackers", ",".join(entry["attackers"]), "--scenario-seed", str(entry["seed"])]
    if entry["level"]:
        cmd += ["--attack-level", entry["level"]]
    if entry["rate_limit_pps"]:
        cmd += ["--rate-limit-pps", str(entry["rate_limit_pps"])]
    if entry.get("ttl"):
        cmd += ["--ttl", str(entry["ttl"])]
    return cmd


def read_power() -> str:
    from scripts import baseline
    return baseline.read_power()


def run_one(entry: Dict[str, Any], out_dir: str) -> Dict[str, Any]:
    from lab.runner import BENIGN_HOSTS, LOCUST_OUT_HOST_DIR
    # chọn tên trước khi gọi runner: chạy lại (thử lại, --resume) giữ lượt cũ và đọc đúng file của lượt mới
    file_tag = next_free(entry["tag"], lambda t: os.path.exists(os.path.join(out_dir, f"{t}.log"))
                         or episode_taken(t, out_dir, LOCUST_OUT_HOST_DIR, BENIGN_HOSTS))
    power_before, t0 = read_power(), time.monotonic()
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    try:
        proc = subprocess.run(build_command({**entry, "tag": file_tag}, out_dir), cwd=ROOT, env=env, capture_output=True,
                              timeout=EPISODE_TIMEOUT_S)
        rc, log = proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        rc, log = -1, f"quá {EPISODE_TIMEOUT_S}s"
    with open(os.path.join(out_dir, f"{file_tag}.log"), "w", encoding="utf-8") as f:
        f.write(log)
    power_after = read_power()
    summary_path = os.path.join(out_dir, f"summary_{file_tag}.json")
    summary: Optional[Dict[str, Any]] = None
    if rc == 0 and os.path.exists(summary_path):
        with open(summary_path, encoding="utf-8") as f:
            summary = json.load(f)
    valid = bool(summary and summary.get("valid")) and power_before == "sac" and power_after == "sac"
    return {**entry, "file_tag": file_tag, "returncode": rc, "wall_s": round(time.monotonic() - t0, 1), "power_before": power_before,
            "power_after": power_after, "valid": valid, "summary": summary_path if summary else None,
            "csv": summary["step_csv"] if summary else None}


def save_index(path: str, index: List[Dict[str, Any]]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(index, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252, không in được tiếng Việt
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--resume", default=None, help="thư mục quét đã có, chạy tiếp")
    parser.add_argument("--dry-run", action="store_true", help="chỉ in kế hoạch")
    parser.add_argument("--probe", action="store_true", help="đợt D: đo mức rate-limit bằng policy rate_limit_probe")
    parser.add_argument("--ttl-test", action="store_true", help="đo TTL 30s so với 60s ở mức 150 pps, kèm No-op làm mẫu số")
    args = parser.parse_args()

    plan = build_ttl_plan(args.reps) if args.ttl_test else build_probe_plan(args.reps) if args.probe else build_plan(args.reps)
    if args.dry_run:
        print(f"{len(plan)} episode, ước {len(plan) * (STEPS * 5 + 17) / 3600:.1f} giờ")
        return 0
    if read_power() != "sac":
        print("Máy đang chạy pin hoặc không rõ nguồn: cắm sạc rồi chạy lại (số đo chạy pin lệch hẳn, config/experiment.yaml).")
        return 2

    out_dir = args.resume or os.path.join(ROOT, "results", "baseline", datetime.now().strftime("%Y%m%d_%H%M%S") + ("_ttl_test" if args.ttl_test else "_rate_probe" if args.probe else "_threshold_sweep"))
    os.makedirs(out_dir, exist_ok=True)
    criteria = os.path.join(out_dir, "tieu_chi.txt")
    if not os.path.exists(criteria):
        with open(criteria, "w", encoding="utf-8") as f:
            f.write(ta.__doc__)
        print(f"tieu_chi.txt sha256={hashlib.sha256(ta.__doc__.encode('utf-8')).hexdigest()[:16]}", flush=True)
    if args.probe or args.ttl_test:
        note = TTL_NOTE if args.ttl_test else PROBE_NOTE
        note_path = os.path.join(out_dir, "tieu_chi_bo_sung.txt")
        if not os.path.exists(note_path):
            with open(note_path, "w", encoding="utf-8") as f:
                f.write(note)
            print(f"tieu_chi_bo_sung.txt sha256={hashlib.sha256(note.encode('utf-8')).hexdigest()[:16]}", flush=True)
    index_path = os.path.join(out_dir, "index.json")
    index = json.load(open(index_path, encoding="utf-8")) if os.path.exists(index_path) else []
    done = {e["tag"] for e in index if e["valid"]}
    index = [e for e in index if e["valid"]]

    failures_in_row = 0
    for n, entry in enumerate(plan, 1):
        if entry["tag"] in done:
            continue
        print(f"[{n}/{len(plan)}] {entry['tag']}", flush=True)
        result = run_one(entry, out_dir)
        if not result["valid"]:
            print(f"   không hợp lệ (rc={result['returncode']}, nguồn {result['power_before']}/{result['power_after']}); thử lại một lần", flush=True)
            result = run_one(entry, out_dir)
        index.append(result)
        save_index(index_path, index)
        failures_in_row = 0 if result["valid"] else failures_in_row + 1
        if failures_in_row >= 2:
            print("2 episode liên tiếp không hợp lệ: dừng, xem log trong", out_dir, flush=True)
            return 3
    print(f"xong: {sum(e['valid'] for e in index)}/{len(plan)} hợp lệ, thư mục {out_dir}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
