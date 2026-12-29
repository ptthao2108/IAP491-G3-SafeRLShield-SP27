"""Đo tác động khi rate_limit của enforcer bị áp NHẦM lên benign1 (nhiệm vụ 4a, 2026-12-25 đêm).

Không phải một attack: đây là kiểm tra "chính sách áp nhầm luật lên host benign" để chọn lại
rate_limit_pps trong config/experiment.yaml (hiện 150, SPEC §6/§7) có căn cứ đo thật, thay vì suy
đoán "benign tối đa 20,6 pps mỗi host nên dưới mức này không mất request" (CHƯA đo, theo chú thích
cũ trong config).

Luồng một lượt, mỗi mức pps trong --rates:
  reset -> Locust benign1+benign2 khởi động (--warmup) -> POST /enforce rate_limit lên benign1
  (qua docker exec gateway curl, giống cách baseline.py đọc /telemetry) -> cửa sổ đo (--window) ->
  rollback.

Dùng lại các hàm tính toán đã có test trong scripts/baseline.py (window_requests, count_good,
lost_share, summarize_probes) để không viết lại logic chưa kiểm.

    python -m scripts.rate_limit_benign_check --rates 50,100,150,300,500
"""

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime

from scripts.baseline import (
    BENIGN_SLOW_MS, BENIGN_REQUESTS_PER_CONN, IPS, PROBE_INTERVAL_S, PROBE_SRC, PROBE_TIMEOUT_S, ROOT, WEB,
    count_good, dexec, lost_share, log, power_valid, read_power, reset_lab,
    summarize_probes, window_requests,
)

LOCUST_DIR = os.path.join(ROOT, "results", "lab_runs", "locust")


def enforce_rate_limit(target_ip, rate, ttl):
    payload = json.dumps({"action": "rate_limit", "target": target_ip, "ttl": ttl, "rate": rate, "burst": 10})
    rc, out, err = dexec("gateway", "curl", "-s", "-m", "10", "-X", "POST",
                         "-H", "Content-Type: application/json", "-d", payload,
                         "http://127.0.0.1:8000/enforce")
    if rc != 0:
        raise RuntimeError(f"enforce rate_limit lỗi: {err.strip() or out.strip()}")
    return json.loads(out)


def rollback():
    rc, out, err = dexec("gateway", "curl", "-s", "-m", "10", "-X", "POST", "http://127.0.0.1:8000/rollback")
    if rc != 0:
        raise RuntimeError(f"rollback lỗi: {err.strip() or out.strip()}")
    return json.loads(out)


def run_one_level(rate, a, out_dir):
    raw = {"rate": rate}
    raw["reset"] = reset_lab()
    power_before = read_power()
    prefix = f"ratecheck_{os.path.basename(out_dir)}_r{rate}"
    locust = []
    for host in ("benign1", "benign2"):
        locust.append(subprocess.Popen(
            ["docker", "exec", "-e", f"LOCUST_REQUEST_LOG=/app/locust/{prefix}_{host}_requests.log",
             "-e", f"LOCUST_TIMEOUT_S={BENIGN_SLOW_MS / 1000}",
             "-e", f"LOCUST_REQUESTS_PER_CONN={BENIGN_REQUESTS_PER_CONN}",
             f"saferl_{host}", "locust", "-f", "/app/locust/locustfile.py", "--headless",
             "--exit-code-on-error", "0",
             "--host", f"http://{WEB}", "-u", str(a.users), "-r", str(a.users),
             "-t", f"{a.warmup + a.window + 5}s", "--only-summary",
             "--csv", f"/app/locust/{prefix}_{host}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(a.warmup)

    enforce_res = enforce_rate_limit(IPS["benign1"], rate, ttl=a.window + 10)
    raw["enforce"] = enforce_res
    if not enforce_res.get("ok"):
        raise RuntimeError(f"enforce rate_limit không ok: {enforce_res}")

    probe = subprocess.Popen(["docker", "exec", "-i", "saferl_prober", "python3", "-", str(a.window),
                              f"http://{WEB}/health", str(PROBE_INTERVAL_S), str(PROBE_TIMEOUT_S)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    probe.stdin.write(PROBE_SRC)
    probe.stdin.close()
    probes = raw["probes"] = []
    reader = threading.Thread(target=lambda: probes.extend(json.loads(l) for l in probe.stdout if l.strip()), daemon=True)
    reader.start()
    log(f"  [rate={rate}] cửa sổ đo {a.window}s")
    time.sleep(a.window)
    probe.wait(timeout=30)
    reader.join(timeout=30)

    rollback()
    for p in locust:
        p.wait(timeout=60)
    locust_failed = [f"locust {host} thoát mã {p.returncode}" for host, p in zip(("benign1", "benign2"), locust) if p.returncode != 0]

    benign_window, benign_good, benign_done = {}, {}, {}
    if probes:
        start_t = min(p["t"] for p in probes)
        for host in ("benign1", "benign2"):
            path = os.path.join(LOCUST_DIR, f"{prefix}_{host}_requests.log")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            with open(os.path.join(out_dir, f"r{rate}_{host}_requests.log"), "w", encoding="utf-8", newline="") as f:
                f.write(text)
            benign_window[host] = window_requests(text, start_t, a.window)
            benign_good[host] = count_good(text, start_t, a.window)
            benign_done[host] = (benign_window[host] or {}).get("requests", 0)

    power = {"before": power_before, "after": read_power()}
    power["valid"] = power_valid(power["before"], power["after"])
    invalid = [] if power["valid"] else [f"nguồn điện {power['before']} -> {power['after']}"]
    if not probes:
        invalid.append("probe không có mẫu nào")
    invalid += locust_failed

    raw["invalid_reasons"] = invalid
    with open(os.path.join(out_dir, f"r{rate}.json"), "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=1, ensure_ascii=False)

    return {
        "rate": rate,
        "valid": not invalid,
        "invalid_reasons": invalid,
        "power": power,
        "benign_window": benign_window,
        "benign_good": sum(benign_good.values()) if benign_good and not locust_failed else None,
        "benign_done": sum(benign_done.values()) if benign_done and not locust_failed else None,
        "probes": summarize_probes(probes),
        "enforce": enforce_res,
    }


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rates", default="50,100,150,300,500")
    p.add_argument("--window", type=int, default=30)
    p.add_argument("--warmup", type=int, default=10)
    p.add_argument("--users", type=int, default=5)
    p.add_argument("--base-request-30s", type=float, nargs="+", default=[232, 239],
                   help="benign-only request_30s đã đo ở mục B (results/baseline/muc_B_20261225_000808), "
                        "dùng làm mẫu số cho benign_lost_share (SPEC §12) thay vì đo lại benign-only")
    a = p.parse_args()
    if read_power() == "pin":
        p.error("máy đang chạy pin: cắm sạc rồi chạy lại")

    out_dir = os.path.join(ROOT, "results", "baseline", datetime.now().strftime("%Y%m%d_%H%M%S") + "_rate_limit_benign")
    os.makedirs(out_dir)
    import scripts.baseline as baseline_mod
    baseline_mod.LOG_FILE = os.path.join(out_dir, "run.log")

    rates = [int(x) for x in a.rates.split(",")]
    summary = {"args": dict(vars(a)), "rates": {}}
    for rate in rates:
        log(f"== {datetime.now():%H:%M:%S} rate_limit={rate}pps lên benign1")
        result = run_one_level(rate, a, out_dir)
        result["benign_lost_share"] = lost_share(result["benign_good"], a.base_request_30s) if result["valid"] else None
        summary["rates"][rate] = result
        log(json.dumps(result, ensure_ascii=False))
        with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    log(f"Đã ghi {out_dir}")


if __name__ == "__main__":
    main()
