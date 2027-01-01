"""Đo nền ở lab (SPEC §4.0 bước 1). Không áp action phòng thủ nào (No-op).

    python -m scripts.baseline --phases check,idle,benign          # không có traffic tấn công
    python -m scripts.baseline --phases syn_flood,http_flood,port_scan,reset
    python -m scripts.baseline --phases benign,http_flood --http-concurrency 25,100 --repeats 3

Trình tự một lượt: reset -> benign chạy (--warmup) -> tấn công chạy (--attack-warmup, chưa ghi) ->
cửa sổ đo (--window). Máy chạy pin thì không đo (chạy pin cho số khác hẳn khi cắm sạc).

Mọi lệnh đi qua `docker exec` (máy host Windows không gọi thẳng được mạng container).
Dữ liệu thô và summary.json ghi vào results/baseline/<thời điểm>/. Script chỉ ghi số đo,
không chọn ngưỡng.
"""

import argparse
import csv
import hashlib
import io
import json
import math
import os
import platform
import re
import subprocess
import sys
import threading
import time
from datetime import datetime

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)  # chạy trực tiếp `python scripts/baseline.py`
from lab.run_names import next_free  # noqa: E402
CONFIG_PATH = os.path.join(ROOT, "config", "experiment.yaml")
ATTACKS = ("syn_flood", "http_flood", "port_scan")
PROBE_TIMEOUT_S = 5.0  # chỉ là giới hạn chờ; ngưỡng tính availability áp sau trên ms đã ghi


def load_config(path=CONFIG_PATH):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def apply_config(cfg):
    """Địa chỉ lab và ngưỡng lấy từ config/experiment.yaml, không viết cứng ở đây."""
    global CFG, WEB, IPS, HOSTS, PROBE_SUCCESS_MS, BENIGN_SLOW_MS, PROBE_INTERVAL_S, BENIGN_REQUESTS_PER_CONN
    CFG = cfg
    WEB, IPS = cfg["lab"]["web_ip"], cfg["lab"]["hosts"]
    HOSTS = {name: ip.rsplit(".", 1)[1] for name, ip in IPS.items()}  # octet cuối, khớp tên counter nft
    PROBE_SUCCESS_MS = cfg["chosen"]["probe_success_timeout_ms"]
    BENIGN_SLOW_MS = cfg["chosen"]["benign_slow_threshold_ms"]
    PROBE_INTERVAL_S = cfg["measure"]["probe_interval_s"]
    BENIGN_REQUESTS_PER_CONN = cfg["chosen"]["benign_requests_per_conn"]


apply_config(load_config())

PROBE_SRC = """
import json, sys, threading, time, urllib.request
window, url, interval, timeout = float(sys.argv[1]), sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
end = time.time() + window
lock = threading.Lock()

def one():
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            r.read(); ok = r.status == 200
    except Exception:
        ok = False
    with lock:
        print(json.dumps({"t": round(t0, 3), "ok": ok, "ms": round((time.time() - t0) * 1000, 2)}), flush=True)

# mỗi interval giây một request mới, không chờ request trước: lúc web chậm vẫn đủ mẫu
threads = []
while time.time() < end:
    threads.append(threading.Thread(target=one))
    threads[-1].start()
    time.sleep(interval)
for t in threads:
    t.join()
"""

# Kill `docker exec` phía host không dừng được tiến trình trong container, nên diệt từ bên trong theo cmdline.
KILL_SRC = """
import os, signal, sys
for pid in os.listdir("/proc"):
    if pid.isdigit() and int(pid) != os.getpid():
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                args = f.read().decode("utf-8", "replace").split("\\0")
            if {os.path.basename(args[0]), *args} & set(sys.argv[1:]):
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass
"""
TRAFFIC = {
    "attacker1": ("/app/attack_runner.py", "nmap"),
    "attacker2": ("/app/attack_runner.py", "nmap"),  # nhiệm vụ 4d: 2 attacker cùng lúc
    "benign1": ("/app/locust/locustfile.py",),
    "benign2": ("/app/locust/locustfile.py",),
    "prober": ("-",),  # probe chạy bằng `python3 -`
}


# ---- tính toán thuần ----

def rates(prev, cur, dt):
    """Gói/giây theo counter. Thiếu mẫu trước hoặc counter bị reset thì None, không đoán."""
    out = {}
    for name, value in cur.items():
        before = prev.get(name)
        ok = before is not None and value >= before and dt > 0
        out[name] = round((value - before) / dt, 2) if ok else None
    return out


def percentile(values, q):
    """Percentile kiểu nearest-rank."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q / 100 * len(ordered)) - 1)]


def summarize_probes(probes):
    """Availability = tỉ lệ probe HTTP 200 trong PROBE_SUCCESS_MS; latency tính trên mọi response 200."""
    ok_ms = [p["ms"] for p in probes if p["ok"]]
    return {
        "n": len(probes),
        "availability": round(sum(ms <= PROBE_SUCCESS_MS for ms in ok_ms) / len(probes), 4) if probes else None,
        "latency_p50_ms": percentile(ok_ms, 50),
        "latency_p95_ms": percentile(ok_ms, 95),
    }


def stats(values):
    values = [v for v in values if v is not None]
    if not values:
        return None
    return {"n": len(values), "mean": round(sum(values) / len(values), 3), "p95": percentile(values, 95),
            "max": max(values)}


def locust_summary(text):
    """Dòng Aggregated của *_stats.csv; không có thì None."""
    for row in csv.DictReader(io.StringIO(text)):
        if row.get("Name") == "Aggregated":
            return {"requests": int(row["Request Count"]), "failures": int(row["Failure Count"]),
                    "median_ms": float(row["Median Response Time"]), "p95_ms": float(row["95%"])}
    return None


def slow_ratio(probes, ms):
    """Tỉ lệ probe lỗi hoặc chậm hơn ms."""
    if not probes:
        return None
    return round(sum(1 for p in probes if not p["ok"] or p["ms"] > ms) / len(probes), 4)


def power_state(text):
    """PowerLineStatus của Windows -> sac, pin hoặc khong_ro."""
    return {"Online": "sac", "Offline": "pin"}.get(text.strip(), "khong_ro")


def linux_power_state(root="/sys/class/power_supply"):
    """Nguồn Mains trong sysfs: online=1 -> sac, 0 -> pin; không có nguồn Mains hoặc đọc lỗi -> khong_ro."""
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return "khong_ro"
    for name in names:
        try:
            with open(os.path.join(root, name, "type"), encoding="utf-8") as f:
                if f.read().strip() != "Mains":
                    continue
            with open(os.path.join(root, name, "online"), encoding="utf-8") as f:
                return {"1": "sac", "0": "pin"}.get(f.read().strip(), "khong_ro")
        except OSError:
            continue
    return "khong_ro"


def power_valid(before, after):
    """Lượt đo dùng được khi nguồn điện không đổi và không phải pin."""
    return before == after and before != "pin"


def window_requests(text, start, window):
    """Thống kê các dòng "t,ms,ok" (ghi bởi locustfile) xong trong [start, start+window)."""
    rows = [line.split(",") for line in text.splitlines() if line]
    rows = [(float(ms), ok == "1") for t, ms, ok in rows if start <= float(t) < start + window]
    if not rows:
        return None
    ms = [m for m, _ in rows]
    return {"requests": len(rows), "failures": sum(1 for _, ok in rows if not ok),
            "median_ms": percentile(ms, 50), "p95_ms": percentile(ms, 95)}


def run_plan(phases, concurrencies, repeats):
    """Xen kẽ các mức trong từng vòng lặp để trôi dạt của máy không dồn vào một mức."""
    return [(phase, level, rep)
            for rep in range(1, repeats + 1)
            for phase in phases
            for level in (concurrencies if phase == "http_flood" else [None])]


def throttle(before, after, dt):
    """Từ hai lần đọc cpu.stat (cgroup v2): số lõi đã dùng và số chu kỳ 100ms bị bó."""
    a, b = ({k: int(v) for k, v in (line.split() for line in text.splitlines())} for text in (before, after))
    return {"cpus_used": round((b["usage_usec"] - a["usage_usec"]) / 1e6 / dt, 3),
            "periods": b["nr_periods"] - a["nr_periods"], "throttled": b["nr_throttled"] - a["nr_throttled"]}


def count_established(proc_net_tcp, src_ip, port=80):
    """Số kết nối ESTABLISHED (01) từ src_ip tới cổng port, đọc từ /proc/net/tcp."""
    remote = "".join(f"{int(o):02X}" for o in reversed(src_ip.split("."))) + ":"
    rows = (line.split() for line in proc_net_tcp.splitlines()[1:])
    return sum(1 for f in rows if f[1].endswith(f":{port:04X}") and f[3] == "01" and f[2].startswith(remote))


def count_good(text, start, window, limit_ms=None):
    """Số request benign thành công trong limit_ms (mặc định theo config), xong trong [start, start+window)."""
    limit_ms = BENIGN_SLOW_MS if limit_ms is None else limit_ms
    rows = (line.split(",") for line in text.splitlines() if line)
    return sum(1 for t, ms, ok in rows if start <= float(t) < start + window and ok == "1" and float(ms) <= limit_ms)


def lost_share(good, base_done):
    """Benign traffic impact (SPEC §12): 1 - thành công / số request xong (kể cả lỗi) trung bình ở benign-only
    cùng tải. Không có nền thì None."""
    if not base_done or not sum(base_done):
        return None
    return round(1 - good / (sum(base_done) / len(base_done)), 4)


def request_rates(samples):
    """Request web nhận mỗi giây (web đếm lúc request đến) giữa hai mẫu liền nhau; mẫu không đọc được (None) thì bỏ."""
    return [(b["web_total_requests"] - a["web_total_requests"]) / b["dt_s"] for a, b in zip(samples, samples[1:])
            if a["web_total_requests"] is not None and b["web_total_requests"] is not None]


# ---- lab ----

LOG_FILE = None


def log(line):
    print(line, flush=True)
    if LOG_FILE:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def watch_cpu(stop, out):
    """docker stats mất vài giây mỗi lần nên chạy ở thread riêng."""
    while not stop.is_set():
        rc, o, _ = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.CPUPerc}}",
                       "saferl_web", "saferl_attacker1", "saferl_gateway"])
        if rc == 0:
            out.append({name.replace("saferl_", ""): float(v.rstrip("%"))
                        for name, v in (line.split() for line in o.splitlines())})

def sh(args, timeout=120, stdin=None):
    # input dạng bytes: text mode trên Windows đổi \n thành \r\n và nft từ chối
    p = subprocess.run(args, capture_output=True, timeout=timeout,
                       input=stdin.encode("utf-8") if stdin else None)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def dexec(container, *cmd, **kw):
    return sh(["docker", "exec"] + (["-i"] if kw.get("stdin") else []) + [f"saferl_{container}", *cmd], **kw)


def must(result):
    rc, out, err = result
    if rc != 0:
        raise RuntimeError(err.strip() or out.strip() or f"exit {rc}")
    return out


def read_power():
    if platform.system() == "Linux":
        return linux_power_state()
    try:
        rc, out, _ = sh(["powershell", "-NoProfile", "-Command",
                         "Add-Type -AssemblyName System.Windows.Forms; "
                         "[System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus"])
    except OSError:
        return "khong_ro"
    return power_state(out if rc == 0 else "")


def get_cpus(container):
    out = must(sh(["docker", "inspect", "-f", "{{.HostConfig.NanoCpus}}", f"saferl_{container}"]))
    return int(out.strip()) / 1e9


def set_cpus(container, cpus):
    must(sh(["docker", "update", "--cpus", str(cpus), f"saferl_{container}"]))


def read_counters():
    out = must(dexec("gateway", "nft", "-j", "list", "counters", "table", "inet", "saferl_defense"))
    return {i["counter"]["name"]: i["counter"]["packets"] for i in json.loads(out)["nftables"] if "counter" in i}


def gateway_telemetry():
    out = must(dexec("gateway", "curl", "-s", "-m", "10", "http://127.0.0.1:8000/telemetry"))
    return json.loads(out)


def reset_lab():
    """Gỡ rule, xóa conntrack, restart web, xóa counter. Trả thời gian từng bước (giây)."""
    steps, t_all = {}, time.monotonic()

    def timed(name, fn):
        t0 = time.monotonic()
        fn()
        steps[name] = round(time.monotonic() - t0, 2)

    def wait_web():
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if dexec("prober", "python3", "-c",
                     f"import urllib.request;urllib.request.urlopen('http://{WEB}/health',timeout=1)")[0] == 0:
                return
            time.sleep(0.5)
        raise RuntimeError("web không lên lại sau 60s")

    timed("stop_traffic", stop_traffic)  # traffic còn sót từ lượt trước làm nhiễm lượt này
    timed("rollback", lambda: must(dexec("gateway", "nft", "flush", "chain", "inet", "saferl_defense", "forward")))
    timed("conntrack_flush", lambda: must(dexec("gateway", "conntrack", "-F")))
    timed("web_restart", lambda: must(sh(["docker", "restart", "saferl_web"])))
    timed("web_ready", wait_web)
    timed("counter_reset", lambda: must(dexec("gateway", "nft", "reset", "counters", "table", "inet", "saferl_defense")))
    steps["total"] = round(time.monotonic() - t_all, 2)
    return steps


def check_env():
    """Kiểm môi trường và cú pháp nft (nft -c: chỉ kiểm, không áp)."""
    nft_rate = """table inet saferl_check {
  set rl { type ipv4_addr; flags dynamic; }
  chain c {
    type filter hook forward priority 0;
    ip saddr %s update @rl { ip saddr limit rate over 5/second burst 10 packets } drop
  }
}
"""
    nft_rate %= IPS["attacker1"]
    nft_set = """table inet saferl_check {
  set net24 {
    type ipv4_addr
    flags interval, timeout
    elements = { 10.10.1.0/24 timeout 60s }
  }
  chain c {
    type filter hook forward priority 0;
    ip saddr @net24 drop
  }
}
"""
    cmds = {
        "docker_server": ["docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}} {{.Server.Arch}}"],
        "nft_version": ["docker", "exec", "saferl_gateway", "nft", "--version"],
        "ip_forward": ["docker", "exec", "saferl_gateway", "cat", "/proc/sys/net/ipv4/ip_forward"],
        "cap_add": ["docker", "inspect", "-f", "{{.HostConfig.CapAdd}}", "saferl_gateway"],
        "web_listen": ["docker", "exec", "saferl_web", "cat", "/proc/net/tcp"],
        "prober_route": ["docker", "exec", "saferl_prober", "ip", "route", "get", WEB],
    }
    out = {}
    for name, cmd in cmds.items():
        rc, o, e = sh(cmd)
        out[name] = {"ok": rc == 0, "output": (o or e).strip()}
    for name, rules in (("nft_check_rate_limit", nft_rate), ("nft_check_set_24", nft_set)):
        rc, o, e = dexec("gateway", "nft", "-c", "-f", "-", stdin=rules)
        out[name] = {"ok": rc == 0, "output": (o or e).strip()}
    # cổng đang LISTEN (state 0A) trên web
    if out["web_listen"]["ok"]:  # đọc lỗi thì giữ nguyên thông báo lỗi
        rows = [line.split() for line in out["web_listen"]["output"].splitlines()[1:]]
        out["web_listen"]["output"] = sorted({int(r[1].split(":")[1], 16) for r in rows if r[3] == "0A"})
    return out


def attack_args(kind, a):
    duration = a.attack_warmup + a.window + 2  # tấn công phủ hết cửa sổ đo
    base = ["python3", "-u", "/app/attack_runner.py", "--type", kind, "--duration", str(duration), "--target", WEB]
    extra = {"syn_flood": ["--rate", str(a.syn_rate)],
             "http_flood": ["--concurrency", str(a.http_concurrency)],
             "port_scan": ["--ports", a.ports]}[kind]
    return base + extra


def stop_traffic():
    """Dừng benign, attack và probe còn chạy trong container. Không raise, để không che lỗi gốc."""
    for container, markers in TRAFFIC.items():
        try:
            rc, _, err = dexec(container, "python3", "-c", KILL_SRC, *markers)
        except (OSError, subprocess.SubprocessError) as e:
            rc, err = 1, str(e)
        if rc != 0:
            log(f"  KHÔNG dừng được traffic ở {container}: {err.strip()}")


def run_phase(phase, a, out_dir, key):
    """Chạy một lượt. Lỗi giữa chừng (kể cả Ctrl-C) thì dừng traffic, ghi dữ liệu đã có rồi raise lại."""
    run = {"procs": [], "threads": [], "stop": threading.Event(), "raw": {"phase": phase}}
    try:
        return measure_phase(phase, a, out_dir, key, run)
    except BaseException as e:
        run["stop"].set()
        stop_traffic()
        for p in run["procs"]:
            if p.poll() is None:
                p.kill()
        for t in run["threads"]:
            t.join(timeout=10)
        run["raw"]["error"] = repr(e)
        write_raw(out_dir, key, run["raw"])
        raise


def write_raw(out_dir, key, raw):
    with open(os.path.join(out_dir, f"{key}.json"), "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=1)


def measure_phase(phase, a, out_dir, key, run):
    """Một lượt: benign khởi động, (nếu có) attack từ attacker1 khởi động, rồi mới ghi cửa sổ đo."""
    raw, stop = run["raw"], run["stop"]
    reset = raw["reset"] = reset_lab()
    power_before = read_power()
    prefix = f"baseline_{os.path.basename(out_dir)}_{key}"
    locust = []
    if phase != "idle":
        for host in ("benign1", "benign2"):
            locust.append(subprocess.Popen(
                ["docker", "exec", "-e", f"LOCUST_REQUEST_LOG=/app/locust/{prefix}_{host}_requests.log",
                 "-e", f"LOCUST_TIMEOUT_S={BENIGN_SLOW_MS / 1000}",
                 "-e", f"LOCUST_REQUESTS_PER_CONN={BENIGN_REQUESTS_PER_CONN}",
                 f"saferl_{host}", "locust", "-f", "/app/locust/locustfile.py", "--headless",
                 "--exit-code-on-error", "0",  # request lỗi là số đo; mã khác 0 chỉ còn là Locust hỏng
                 "--host", f"http://{WEB}", "-u", str(a.users), "-r", str(a.users),
                 "-t", f"{a.warmup + a.attack_warmup + a.window + 5}s", "--only-summary",
                 "--csv", f"/app/locust/{prefix}_{host}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            run["procs"].append(locust[-1])
        time.sleep(a.warmup)

    attackers = getattr(a, "attackers", None) or ["attacker1"]  # nhiệm vụ 4d: hỗ trợ cả attacker1 và attacker2
    attacks, at_attack_start = {}, None
    if phase in ATTACKS:
        at_attack_start = read_counters()  # trước khi bắn, để không sót đợt gói đầu (port scan)
        for name in attackers:
            attacks[name] = subprocess.Popen(["docker", "exec", f"saferl_{name}", *attack_args(phase, a)],
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                             encoding="utf-8", errors="replace")
            run["procs"].append(attacks[name])
    if phase != "idle":
        log(f"  [{key}] khởi động {a.attack_warmup}s, chưa ghi")
        time.sleep(a.attack_warmup)

    probe = subprocess.Popen(["docker", "exec", "-i", "saferl_prober", "python3", "-", str(a.window),
                              f"http://{WEB}/health", str(PROBE_INTERVAL_S), str(PROBE_TIMEOUT_S)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    run["procs"].append(probe)
    probe.stdin.write(PROBE_SRC)
    probe.stdin.close()
    probes, cpu = raw["probes"], raw["cpu"] = [], []
    reader = threading.Thread(target=lambda: probes.extend(json.loads(l) for l in probe.stdout if l.strip()), daemon=True)
    reader.start()
    watcher = threading.Thread(target=watch_cpu, args=(stop, cpu), daemon=True)
    watcher.start()
    run["threads"] += [reader, watcher]

    def cpu_stat(container):
        return must(dexec(container, "cat", "/sys/fs/cgroup/cpu.stat"))

    stat_before = {c: cpu_stat(c) for c in ("attacker1", "web")}
    stat_t = time.monotonic()
    before_t = time.monotonic()  # trước khi đọc, cùng mốc với t0 của các mẫu
    before = raw["counters_before"] = read_counters()

    samples = raw["samples"] = []
    prev, prev_t = before, before_t
    start = time.monotonic()
    seen = 0
    for step in range(1, int(a.window // a.dt) + 1):
        time.sleep(max(0.0, start + step * a.dt - time.monotonic()))
        t0 = time.monotonic()
        cur = read_counters()
        t_nft = time.monotonic()
        tel = gateway_telemetry()
        t_tel = time.monotonic()
        conns = count_established(must(dexec("web", "cat", "/proc/net/tcp")), IPS["attacker1"])
        samples.append({
            "step": step,
            "web_conns_from_attacker": conns,
            "dt_s": round(t0 - prev_t, 3),
            "nft_read_s": round(t_nft - t0, 3),
            "telemetry_call_s": round(t_tel - t_nft, 3),
            "gateway_collect_ms": tel["collect_ms"],
            "web_total_requests": tel["web"]["total_requests"] if tel["web"]["metrics_ok"] else None,
            "conntrack_total": tel["conntrack"]["total"] if tel["conntrack"].get("ok", True) else None,
            "counters": cur,
            "pps": rates(prev, cur, t0 - prev_t),
        })
        new, seen = probes[seen:], len(probes)
        x, last_cpu = samples[-1], (cpu[-1] if cpu else {})
        log(f"  [{phase}] t={step * a.dt:>3.0f}s attacker_pps={x['pps'].get('ip_21_tot')} syn/s={x['pps'].get('ip_21_syn')}"
            f" | probe {sum(p['ok'] for p in new)}/{len(new)} ok max={max((p['ms'] for p in new), default=None)}ms"
            f" | CPU% web={last_cpu.get('web')} attacker={last_cpu.get('attacker1')} gw={last_cpu.get('gateway')}"
            f" | kết nối attacker ở web={x['web_conns_from_attacker']}")
        prev, prev_t = cur, t0

    stat_dt = time.monotonic() - stat_t
    cpu_throttle = {c: throttle(stat_before[c], cpu_stat(c), stat_dt) for c in stat_before}
    probe.wait(timeout=30)
    reader.join(timeout=30)
    attack_logs = {name: p.communicate(timeout=a.window + 60)[0] for name, p in attacks.items()}
    after = read_counters()
    stop.set()
    watcher.join(timeout=30)
    for p in locust:
        p.wait(timeout=60)
    locust_failed = [f"locust {host} thoát mã {p.returncode}"
                     for host, p in zip(("benign1", "benign2"), locust) if p.returncode != 0]
    benign = {}
    benign_window, benign_good, benign_done = {}, {}, {}
    for host in ("benign1", "benign2") if locust else ():
        for suffix, target in (("_stats.csv", "_locust.csv"), ("_requests.log", "_requests.log")):
            path = os.path.join(ROOT, "results", "lab_runs", "locust", f"{prefix}_{host}{suffix}")
            if locust_failed and not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            with open(os.path.join(out_dir, f"{key}_{host}{target}"), "w", encoding="utf-8", newline="") as f:
                f.write(text)
            if target == "_locust.csv":
                benign[host] = locust_summary(text)  # cả lượt, gồm cả khởi động
            elif probes:
                start_t = min(p["t"] for p in probes)
                benign_window[host] = window_requests(text, start_t, a.window)
                benign_good[host] = count_good(text, start_t, a.window)
                benign_done[host] = (benign_window[host] or {}).get("requests", 0)
    power = {"before": power_before, "after": read_power()}
    power["valid"] = power_valid(power["before"], power["after"])
    invalid = [] if power["valid"] else [f"nguồn điện {power['before']} -> {power['after']}"]
    for name, p in attacks.items():
        if p.returncode != 0:
            invalid.append(f"attack_runner ({name}) thoát mã {p.returncode}")
    if probe.returncode != 0:
        invalid.append(f"probe thoát mã {probe.returncode}")
    if not probes:
        invalid.append("probe không có mẫu nào")
    for name in attacks:
        packets = f"ip_{HOSTS[name]}_tot"
        if after[packets] <= before[packets]:
            invalid.append(f"gateway không thấy gói nào từ {name} trong cửa sổ đo")
    invalid += locust_failed
    if invalid:
        log(f"  [{key}] KHÔNG DÙNG ĐƯỢC: {'; '.join(invalid)}")
    web_up = dexec("prober", "python3", "-c",
                   f"import urllib.request;urllib.request.urlopen('http://{WEB}/health',timeout=3)")[0] == 0

    raw.update(attack_log=attack_logs, counters_after=after)
    write_raw(out_dir, key, raw)

    hosts = {}
    for name, oct4 in HOSTS.items():
        hosts[name] = {
            "pkt_rate": stats([s["pps"].get(f"ip_{oct4}_tot") for s in samples]),
            # counter *_syn đếm mọi SYN tới web (gồm cả cổng khác 80) = kết nối mới được thử
            "new_conn_rate": stats([s["pps"].get(f"ip_{oct4}_syn") for s in samples]),
        }
    web_rps = request_rates(samples)
    result = {
        "valid": not invalid,
        "invalid_reasons": invalid,
        "power": power,
        "cpu_throttle": cpu_throttle,
        "web_conns_from_attacker": stats([s["web_conns_from_attacker"] for s in samples]),
        "web_received_rps": stats(web_rps),
        "benign_window": benign_window,
        "benign_good": sum(benign_good.values()) if benign_good and not locust_failed else None,
        "benign_done": sum(benign_done.values()) if benign_done and not locust_failed else None,
        "web_metrics_missing": sum(1 for s in samples if s["web_total_requests"] is None),
        "reset_s": reset,
        "probes": summarize_probes(probes),
        "probe_max_ms": max((p["ms"] for p in probes), default=None),
        "probe_slow_ratio": {f">{ms}ms": slow_ratio(probes, ms) for ms in (100, 500, 1000, 2000, 4000)},
        "benign_locust": benign,
        "cpu_percent": {k: stats([c.get(k) for c in cpu]) for k in ("web", "attacker1", "gateway")},
        "web_up_after": web_up,
        "hosts": hosts,
        "step_dt_s": stats([s["dt_s"] for s in samples]),
        "nft_read_s": stats([s["nft_read_s"] for s in samples]),
        "telemetry_call_s": stats([s["telemetry_call_s"] for s in samples]),
        "gateway_collect_ms": stats([s["gateway_collect_ms"] for s in samples]),
    }
    if phase == "port_scan":
        oct4 = HOSTS["attacker1"]
        start_counters = at_attack_start or before  # gồm cả đoạn khởi động
        result["scan_syn_to_non80_packets"] = after[f"ip_{oct4}_scan"] - start_counters[f"ip_{oct4}_scan"]
    if attacks:
        result["attack_log_tail"] = {name: log.strip().splitlines()[-2:] for name, log in attack_logs.items()}
    return result


def main():
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--phases", default="check,idle,benign",
                   help="check, idle, benign, syn_flood, http_flood, port_scan, reset")
    p.add_argument("--window", type=int, default=CFG["measure"]["window_s"], help="giây đo mỗi phase")
    p.add_argument("--warmup", type=int, default=10, help="giây cho Locust khởi động")
    p.add_argument("--attack-warmup", type=int, default=20,
                   help="giây tấn công chạy trước khi ghi (đo được: 100 luồng đủ sau ~5s khi dựng sẵn opener)")
    p.add_argument("--repeats", type=int, default=1, help="số vòng lặp, các mức xen kẽ nhau")
    p.add_argument("--web-cpus", type=float, help="đặt tạm CPU cho web, trả lại sau khi đo")
    p.add_argument("--attacker-cpus", type=float, help="đặt tạm CPU cho attacker1, trả lại sau khi đo")
    p.add_argument("--dt", type=float, default=5.0)
    p.add_argument("--users", type=int, default=5, help="Locust users mỗi host benign")
    p.add_argument("--syn-rate", type=int, default=50)
    p.add_argument("--http-concurrency", default=str(CFG["chosen"]["http_flood_concurrency"]), help="một hoặc nhiều mức, cách nhau bằng dấu phẩy")
    p.add_argument("--ports", default="1-1000")
    p.add_argument("--reset-repeats", type=int, default=5)
    p.add_argument("--attackers", default="attacker1",
                   help="attacker1, attacker2, hoặc attacker1,attacker2 (cả hai cùng lúc, nhiệm vụ 4d)")
    a = p.parse_args()
    phases = a.phases.split(",")
    unknown = set(phases) - {"check", "idle", "benign", "reset", *ATTACKS}
    if unknown:
        p.error(f"phase không hợp lệ: {', '.join(sorted(unknown))}")
    a.attackers = [x.strip() for x in a.attackers.split(",") if x.strip()]
    unknown_attackers = set(a.attackers) - {"attacker1", "attacker2"}
    if unknown_attackers:
        p.error(f"--attackers không hợp lệ: {', '.join(sorted(unknown_attackers))}")
    levels = [int(x) for x in str(a.http_concurrency).split(",")]
    traffic_phases = [ph for ph in phases if ph in ("idle", "benign", *ATTACKS)]
    if traffic_phases and read_power() == "pin":
        p.error("máy đang chạy pin: cắm sạc rồi chạy lại")

    out_dir = os.path.join(ROOT, "results", "baseline", datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out_dir)
    global LOG_FILE
    LOG_FILE = os.path.join(out_dir, "run.log")
    def git(*args):
        return sh(["git", "-C", ROOT, *args, "--", ".", ":(exclude)results"])[1]

    summary = {"args": dict(vars(a)), "host": platform.platform(),
               "git_head": sh(["git", "-C", ROOT, "rev-parse", "HEAD"])[1].strip(),
               "git_dirty": git("status", "--porcelain").splitlines(),
               "git_diff_sha256": hashlib.sha256(git("diff", "HEAD").encode("utf-8")).hexdigest(),
               "config": {"probe_interval_s": PROBE_INTERVAL_S, "probe_success_timeout_ms": PROBE_SUCCESS_MS,
                          "benign_slow_threshold_ms": BENIGN_SLOW_MS,
                          "benign_requests_per_conn": BENIGN_REQUESTS_PER_CONN, "lab": CFG["lab"]}}
    plan = [(ph, None, 1) for ph in phases if ph not in traffic_phases]
    plan += run_plan(traffic_phases, levels, a.repeats)
    wanted = {"web": a.web_cpus, "attacker1": a.attacker_cpus}
    original = {c: get_cpus(c) for c, v in wanted.items() if v}
    try:
        for c in original:
            set_cpus(c, wanted[c])
        summary["cpus"] = {c: get_cpus(c) for c in ("gateway", "web", "attacker1", "benign1", "prober")}
        log(f"cpus={summary['cpus']}")
        for phase, level, rep in plan:
            a.http_concurrency = level or levels[0]
            key = phase + (f"_c{level}" if level and len(levels) > 1 else "") + (f"_r{rep}" if a.repeats > 1 else "")
            key = next_free(key, lambda k: k in summary)   # phase khai hai lần: _v2, không đè file của lượt trước
            log(f"== {datetime.now():%H:%M:%S} {key} (window={a.window}s syn_rate={a.syn_rate} http_concurrency={a.http_concurrency})")
            if phase == "check":
                summary[key] = check_env()
            elif phase == "reset":
                runs = [reset_lab() for _ in range(a.reset_repeats)]
                summary[key] = {"runs": runs, "total_s": stats([r["total"] for r in runs])}
            else:
                summary[key] = run_phase(phase, a, out_dir, key)
            with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2, ensure_ascii=False)
            log(json.dumps(summary[key], ensure_ascii=False))
        name = lambda k: re.sub(r"_v\d+$", "", k)      # hậu tố phiên bản không đổi loại phase
        base = [v["benign_done"] for k, v in summary.items() if name(k).split("_r")[0] == "benign" and v["valid"]]
        for k, v in summary.items():
            if name(k).split("_c")[0].split("_r")[0] in ATTACKS:
                v["benign_lost_share"] = lost_share(v["benign_good"], base) if v["valid"] else None
                log(f"{k}: benign bị mất {v['benign_lost_share']}")
        with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    finally:
        for c, v in original.items():
            set_cpus(c, v)
    log(f"Đã ghi {out_dir}")


if __name__ == "__main__":
    main()
