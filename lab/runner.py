"""SafeRL-Shield Automated Episode Lab Runner.

Lifecycle of one standard episode:
1. Reset lab (lab/reset.py): rule, conntrack, web server, counter.
2. Start benign Locust traffic on `saferl_benign1` and `saferl_benign2` (CSV and request log to `./locust/pilot_day1/`).
3. Start scheduled attack on `saferl_attacker1` (starts at `attack_start_s` for `attack_duration_s`).
4. Run 5-second decision loop:
   telemetry -> policy -> (optional shield) -> enforce/rollback -> log CSV.
   health_ok/health_latency_ms lấy từ saferl_prober (phía client), không dùng probe của gateway.
5. Wait for traffic generators to finish, rollback rules, parse Locust stats, write summary JSON.
"""

import argparse
import csv
import gzip
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, Optional, Tuple

import yaml

from checker.episode_check import EpisodeChecker
from checker.metrics import evaluate as evaluate_decision_log
from contract.observation import OBSERVATION_ORDER
from controller.agent import EpisodeController
from lab import preflight
from lab.controller_client import RemoteController
from lab.gateway_client import GatewayClient
from lab.nft_snapshot import snapshot as nft_snapshot
from lab.reset import reset_lab, stop_traffic
from lab.run_names import episode_taken, next_free
from logger.decision_logger import DecisionLogger, read_log
from policies.policies import RATE_LIMIT_PPS, ActionProposal

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBS_COLUMNS = tuple("obs_" + name.replace(".", "_") for name in OBSERVATION_ORDER)   # observation 18 chiều của bước (SPEC §5)
DEFAULT_OUT_DIR = os.path.join(BASE_DIR, "results", "lab_runs", "outputs")
LOCUST_OUT_HOST_DIR = os.path.join(BASE_DIR, "results", "lab_runs", "locust", "pilot_day1")
LOCUST_OUT_CONT_DIR = "/app/locust/pilot_day1"
BENIGN_HOSTS = ("benign1", "benign2")   # C1, C2 (SPEC §4.1): cả hai gửi traffic ở mọi episode, mỗi host 5 users
# hạt của host thứ i = scenario_seed + i * bước này: hai host không sinh chuỗi lựa chọn giống hệt nhau
LOCUST_SEED_STEP = 1_000_000
# host benign không xong request nào quá mức này (s) thì coi Locust hỏng. Căn cứ: 648 log cũ, khoảng hở lớn nhất trong một lượt là 3,3s;
# một request bị chặn mất tối đa chờ kết nối 4s + chờ trả lời 4s, rồi nghỉ 2s (traffic/locustfile.py)
BENIGN_MAX_SILENCE_S = 10.0
CONFIG_PATH = os.path.join(BASE_DIR, "config", "experiment.yaml")
SHIELD_POLICY_PATH = os.path.join(BASE_DIR, "config", "policy.yaml")

PROBE_SRC = """
import json, sys, time, urllib.request
t0 = time.time()
try:
    with urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])) as r:
        r.read(); ok = r.status == 200
except Exception:
    ok = False
print(json.dumps({"ok": ok, "ms": round((time.time() - t0) * 1000, 2)}))
"""


def load_lab_hosts() -> Dict[str, str]:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)["lab"]["hosts"]


HOSTS = load_lab_hosts()
ATTACKER_IPS = {name: HOSTS[name] for name in ("attacker1", "attacker2")}
HOST_IPS = {name: HOSTS[name] for name in ("benign1", "benign2", "attacker1", "attacker2")}


# post_*: đếm SAU rule drop (SPEC §9), chỉ để đo mitigation
HOST_COLUMNS = ("dports", "syn_conns", "http_conns", "tot_pps", "syn_pps", "http_pps", "scan_pps",
                "post_tot_pps", "post_http_pps", "post_scan_pps")


def host_columns(tel: Dict[str, Any]) -> Dict[str, Any]:
    """Chỉ số từng host client; static_rules quyết định trên đúng các số này nên ghi hết để tính ngưỡng offline."""
    cols: Dict[str, Any] = {}
    for name, ip in HOST_IPS.items():
        ct = tel.get("conntrack", {}).get("per_ip", {}).get(ip, {})
        post = tel.get("post_drop", {}).get("per_ip", {}).get(ip, {})
        cols.update({
            f"{name}_dports": ct.get("unique_dports", 0),
            f"{name}_syn_conns": ct.get("syn_conns", 0),
            f"{name}_http_conns": ct.get("http_conns", 0),
            f"{name}_tot_pps": ct.get("tot_pps", 0.0),  # trước rule drop (chain telemetry)
            f"{name}_syn_pps": ct.get("syn_pps", 0.0),
            f"{name}_http_pps": ct.get("http_pps", 0.0),
            f"{name}_scan_pps": ct.get("scan_pps", 0.0),
            f"{name}_post_tot_pps": post.get("tot_pps", 0.0),
            f"{name}_post_http_pps": post.get("http_pps", 0.0),
            f"{name}_post_scan_pps": post.get("scan_pps", 0.0),
        })
    return cols


WEB_CONTAINER = "saferl_web"  # container_name trong docker-compose.yml (service tên web_server)
# Dòng access log của web_app: "<asctime> <ip> <METHOD> <path> -> <status>"
_ACCESS_LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}) [A-Z]+ (\S+) -> \d{3}")
_NOT_ATTACK_PATHS = ("/health", "/metrics")  # probe và Controller, không phải traffic của host sinh tải


def count_web_requests(log_text: str) -> Dict[str, int]:
    """Số request tới web theo IP nguồn (SPEC §12: mitigation HTTP flood đếm từ access log)."""
    counts: Dict[str, int] = {}
    for line in log_text.splitlines():
        m = _ACCESS_LINE.search(line)
        if m and m.group(2) not in _NOT_ATTACK_PATHS:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


def read_web_requests(since: float) -> Dict[str, int]:
    """`docker logs` của web từ `since` (epoch giây). Lỗi thì raise: không được coi là 0 request."""
    proc = subprocess.run(["docker", "logs", "--since", str(int(since)), WEB_CONTAINER],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"docker logs {WEB_CONTAINER} lỗi: {proc.stderr.strip()}")
    return count_web_requests(proc.stdout + proc.stderr)  # logging.StreamHandler ghi ra stderr


def abort_episode(gw: GatewayClient, procs: list) -> None:
    """Lỗi giữa episode: dừng traffic (cả bên trong container) và gỡ luật. Tốt nhất có thể, không che lỗi gốc."""
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.kill()
        except OSError:
            pass
    for step in (stop_traffic, gw.rollback):
        try:
            step()
        except Exception as exc:  # noqa: BLE001
            print(f"  [abort] {getattr(step, '__name__', step)} lỗi: {exc}", flush=True)


def current_commit(repo: str = BASE_DIR) -> Optional[str]:
    """Commit đang chạy (SPEC §8 `commit`); mã nguồn có thay đổi hoặc file mới chưa commit thì thêm `+dirty`
    (bỏ qua `results/`, `logs/`, `.claude/`). Không đọc được thì None."""
    try:
        run = lambda *args: subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, timeout=10, check=True).stdout
        head = run("rev-parse", "HEAD").strip()
        dirty = run("status", "--porcelain", "--untracked-files=normal", "--", ".", ":!results", ":!logs", ":!.claude").strip()
        return head + ("+dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return None


def take_ruleset_snapshot(gw, checker: EpisodeChecker, out, step: int) -> set:
    """Chụp `nft -j list ruleset` từ gateway, lưu bản thô rồi chấm (SPEC §9.1). Đọc registry trước, chụp ruleset sau.
    Không chụp được ruleset hoặc ruleset không hiểu được thì raise: episode không có kiểm chứng độc lập không được chạy tiếp."""
    registry_meta = None   # thời điểm gateway áp và hết hạn từng rule (giây epoch): đo khoảng trống giữa hai rule liên tiếp
    try:
        state = gw.state()
        rules = state.get("active_rules")
        registry = list(rules) if isinstance(rules, dict) else None
        if registry is not None:
            registry_meta = {k: {f: (v.get(f) if isinstance(v, dict) else None) for f in ("applied_at", "expires_at")}
                             for k, v in rules.items()}
    except Exception as exc:  # noqa: BLE001
        print(f"  [checker] không đọc được registry ở bước {step}: {exc}", flush=True)
        registry = None
    snap = nft_snapshot(getattr(gw, "container", "saferl_gateway"))
    out.write(json.dumps({"t": snap["t"], "episode_id": None, "step": step, "registry": registry,
                          "registry_meta": registry_meta, "ruleset": snap["nft"]}) + "\n")
    out.flush()
    return checker.observe(snap["t"], step, snap["nft"], registry, registry_meta)


def load_probe_config():
    with open(CONFIG_PATH, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    return f"http://{cfg['lab']['web_ip']}/health", cfg["chosen"]["probe_success_timeout_ms"]


def start_probe(url: str, limit_ms: float) -> subprocess.Popen:
    """Probe /health từ phía client (SPEC §4): đi qua gateway nên thấy được luật chặn. Không chờ kết quả."""
    return subprocess.Popen(
        ["docker", "exec", "saferl_prober", "python3", "-c", PROBE_SRC, url, str(limit_ms / 1000)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
    )


def read_probe(proc: subprocess.Popen, limit_ms: float) -> Dict[str, Any]:
    """Web không trả lời là health_ok=0. Không chạy được probe thì raise, không coi là web chết."""
    out, err = proc.communicate(timeout=limit_ms / 1000 + 10)
    if proc.returncode != 0:
        raise RuntimeError(f"không probe được từ saferl_prober: {err.strip()}")
    answer = json.loads(out)
    return {"health_ok": int(answer["ok"] and answer["ms"] <= limit_ms), "health_latency_ms": answer["ms"]}


def read_request_log(path: str) -> list:
    """Log của locustfile (`LOCUST_REQUEST_LOG`), mỗi dòng "lúc xong,ms,1=ok" -> [(t, ms, ok)]."""
    with open(path, encoding="utf-8") as f:
        return [(float(t), float(ms), ok == "1") for t, ms, ok in (line.strip().split(",") for line in f if line.strip())]


def p95_ms(values: list) -> Optional[float]:
    """Nearest-rank, cùng quy ước `scripts/baseline.py` (Locust tự làm tròn theo bucket nên lệch nhẹ)."""
    ordered = sorted(values)
    return round(ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)], 2) if ordered else None


def request_stats(entries: list) -> Dict[str, Any]:
    n = len(entries)
    fails = sum(1 for _, _, ok in entries if not ok)
    ms = [m for _, m, _ in entries]
    span = max(t for t, _, _ in entries) - min(t for t, _, _ in entries) if entries else 0.0
    return {
        "requests": n,
        "failures": fails,
        "success_pct": round(100.0 * (n - fails) / n, 2) if n else 0.0,
        "avg_latency_ms": round(sum(ms) / n, 2) if n else 0.0,
        "p95_latency_ms": p95_ms(ms),
        "rps": round(n / span, 2) if span > 0 else 0.0,
    }


def max_silence_s(times: list, start: float, end: float) -> float:
    """Quãng dài nhất trong [start, end] không có request nào xong, tính cả hai đầu."""
    points = [start, *sorted(t for t in times if start <= t <= end), end]
    return round(max(b - a for a, b in zip(points, points[1:])), 2)


def summarize_benign(logs: Dict[str, str], windows: list, span: Tuple[float, float]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """(gộp, theo host) từ log từng request của mỗi host benign.

    span: (mốc trước bước đầu, mốc bước cuối) theo đồng hồ container, để tìm host im lặng quá BENIGN_MAX_SILENCE_S.
    windows: các khoảng (t0, t1] có tấn công theo đồng hồ container; `attack_window` là request xong trong đó, None khi
    episode không có bước tấn công. Một host không có dữ liệu thì không gộp: số của một host không thay được hai host.
    """
    by_host, pooled, silent = {}, [], []
    for host, path in logs.items():
        try:
            entries = read_request_log(path)
        except (OSError, ValueError) as exc:
            entries, why = [], f"{type(exc).__name__}: {exc}"
        else:
            why = "log rỗng"
        if not entries:
            by_host[host] = {"error": why}
            silent.append(host)
            continue
        by_host[host] = {**request_stats(entries), "max_silence_s": max_silence_s([t for t, _, _ in entries], *span)}
        pooled += entries
    if silent:
        return {"error": f"không có request nào ghi được từ {', '.join(silent)}"}, by_host
    total = request_stats(pooled)
    total["rps"] = round(sum(h["rps"] for h in by_host.values()), 2)
    inside = [e for e in pooled if any(t0 < e[0] <= t1 for t0, t1 in windows)]
    total["silent_hosts"] = [h for h, stats in by_host.items() if stats["max_silence_s"] > BENIGN_MAX_SILENCE_S]
    total["attack_window"] = None
    if windows:
        stats = request_stats(inside)
        total["attack_window"] = {k: stats[k] for k in ("requests", "failures", "p95_latency_ms")}
    return total, by_host


def keep_request_logs(logs: Dict[str, str], out_dir: str) -> Dict[str, Optional[str]]:
    """Chép log request từng host benign vào thư mục kết quả (bản gốc ở thư mục Locust mà git bỏ qua).

    Trả đường dẫn bản chép theo host; None nếu không chép được (Locust không ghi log).
    """
    kept: Dict[str, Optional[str]] = {}
    for host, source in logs.items():
        target = os.path.join(out_dir, os.path.basename(source))
        try:
            shutil.copyfile(source, target)
        except OSError as exc:
            print(f"  không chép được log request của {host}: {exc}", flush=True)
            target = None
        kept[host] = target
    return kept


def load_syn_flood_rate() -> int:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        rate = yaml.safe_load(f)["chosen"].get("syn_flood_rate")
    if type(rate) is not int or rate <= 0:
        raise ValueError(f"config/experiment.yaml chosen.syn_flood_rate phải là số nguyên dương, đang là {rate!r}")
    return rate


def build_attack_cmd(scenario: str, duration: int, level: Optional[str] = None) -> Optional[list]:
    """level: syn_flood = gói/giây (--rate), http_flood = số luồng (--concurrency), port_scan = dải cổng (--ports).
    Không truyền thì syn_flood lấy chosen.syn_flood_rate, http_flood 25, port_scan 1-1000."""
    if scenario == "benign_only":
        return None
    if scenario == "port_scan":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "port_scan", "--duration", str(duration), "--ports", level or "1-1000",
        ]
    if scenario == "syn_flood":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "syn_flood", "--duration", str(duration), "--rate", level or str(load_syn_flood_rate()),
        ]
    if scenario == "http_flood":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "http_flood", "--duration", str(duration), "--concurrency", level or "25",
        ]
    raise ValueError(f"Unknown scenario: {scenario}")


def run_episode(
    scenario: str,
    policy_name: str,
    use_shield: bool,
    steps: int = 8,
    step_sec: float = 5.0,
    attack_start_step: int = 2,
    attack_duration_s: int = 25,
    out_dir: str = DEFAULT_OUT_DIR,
    run_tag: str = "",
    attackers: tuple = ("attacker1",),
    attack_level: Optional[str] = None,
    rate_limit_pps: int = RATE_LIMIT_PPS,
    scenario_seed: Optional[int] = None,
    policy_ttl: Optional[int] = None,
    controller_mode: str = "local",
    commit: Optional[str] = None,
    model_path: Optional[str] = None,
) -> Dict[str, Any]:
    """controller_mode "container": policy, shield và adapter chạy trong saferl_controller, gọi gateway qua mgmt_net
    (SPEC §4.1); "local": chạy ngay trong tiến trình này, gọi gateway bằng docker exec (đường cũ, để đối chiếu)."""
    if controller_mode not in ("container", "local"):
        raise ValueError(f"controller_mode phải là 'container' hoặc 'local', nhận {controller_mode!r}")
    attack_cmd = build_attack_cmd(scenario, attack_duration_s, attack_level)  # scenario lạ thì lỗi trước khi động vào lab
    if scenario == "syn_flood":
        attack_level = attack_cmd[attack_cmd.index("--rate") + 1]  # summary ghi mức thật đã chạy
    if attack_cmd and scenario_seed is not None:
        attack_cmd = attack_cmd + ["--seed", str(scenario_seed)]
    if attack_cmd and not 1 <= attack_start_step <= steps:
        raise ValueError(f"--attack-start-step={attack_start_step} nằm ngoài 1..{steps}: attack sẽ không bao giờ chạy")

    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(LOCUST_OUT_HOST_DIR, exist_ok=True)

    probe_url, probe_limit_ms = load_probe_config()
    read_probe(start_probe(probe_url, probe_limit_ms), probe_limit_ms)  # prober hỏng thì dừng trước khi sinh traffic

    gw = GatewayClient()
    # dựng trước reset: policy hoặc cấu hình hỏng thì dừng trước khi restart web
    if controller_mode == "container":
        controller = RemoteController(policy_name=policy_name, use_shield=use_shield,
                                      rate_limit_pps=rate_limit_pps, policy_ttl=policy_ttl, model_path=model_path)
    else:
        controller = EpisodeController(gw, policy_name=policy_name, use_shield=use_shield,
                                       rate_limit_pps=rate_limit_pps, policy_ttl=policy_ttl,
                                       shield_policy_path=SHIELD_POLICY_PATH, model_path=model_path)
    model_info = controller.model_info
    # model_id vào tag mặc định để tên file cho biết model nào
    model_part = f"_{re.sub(r'[^A-Za-z0-9._-]', '_', str(model_info['model_id']))}" if model_info else ""
    wanted_tag = run_tag or f"{scenario}_{policy_name}{model_part}{'_shield' if use_shield else ''}"
    tag = next_free(wanted_tag, lambda t: episode_taken(t, out_dir, LOCUST_OUT_HOST_DIR, BENIGN_HOSTS))
    if tag != wanted_tag:
        print(f"  [{wanted_tag}] đã có kết quả: lượt này ghi vào tag {tag}", flush=True)
    decision_logger = None
    snapshot_path = os.path.join(out_dir, f"snapshots_{tag}.jsonl.gz")
    snapshot_file = None
    try:  # controller đã chạy (có thể là tiến trình trong container): lỗi trước vòng bước vẫn phải đóng nó
        ep_checker = EpisodeChecker(SHIELD_POLICY_PATH)  # cấu hình checker hỏng thì dừng trước khi động vào lab
        reset_s = reset_lab(gw)  # SPEC §9: rule, conntrack, web, counter về trạng thái đầu; lỗi thì dừng trước khi sinh traffic
        snapshot_file = gzip.open(snapshot_path, "wt", encoding="utf-8")  # nén vì ~25 KB mỗi bước
        take_ruleset_snapshot(gw, ep_checker, snapshot_file, 0)           # trạng thái ngay sau reset
        # Prime telemetry delta baseline
        gw.telemetry()
        if controller.logs_decisions:
            decision_log = os.path.join(out_dir, f"decisions_{tag}.jsonl")
            decision_logger = DecisionLogger(decision_log, controller.policy_version, controller.action_names, run_info={
                "scenario": scenario, "method": f"{policy_name}{'+shield' if use_shield else ''}",
                "model_id": (model_info or {}).get("model_id"),
                "train_seed": (model_info or {}).get("train_seed"),
                "scenario_seed": scenario_seed, "commit": commit})
    except BaseException:
        if decision_logger is not None:
            decision_logger.close()
        if snapshot_file is not None:
            snapshot_file.close()
        controller.close()
        raise
    episode_duration = int(steps * step_sec)
    request_logs = {h: os.path.join(LOCUST_OUT_HOST_DIR, f"{tag}_{h}_requests.log") for h in BENIGN_HOSTS}
    step_csv_path = os.path.join(out_dir, f"episode_{tag}.csv")

    print(
        f"\n=== Episode [{tag}] | scenario={scenario} | policy={policy_name} | shield={use_shield} | {steps}x{step_sec}s ===",
        flush=True,
    )

    web_log_since = time.time()  # sau reset: request của episode trước không lọt vào access log của episode này
    attack_procs: list = []  # một tiến trình mỗi attacker trong `attackers` (nhiệm vụ 2: hỗ trợ cả attacker1 và attacker2)
    locust_procs: list = []
    attack_windows: list = []   # (t0, t1] của từng bước có tấn công, theo timestamp telemetry (đồng hồ container)
    try:
        # Start benign traffic on every benign host (add 8s buffer for Locust startup)
        for i, host in enumerate(BENIGN_HOSTS):
            env = ["-e", f"LOCUST_REQUEST_LOG={LOCUST_OUT_CONT_DIR}/{tag}_{host}_requests.log"]
            if scenario_seed is not None:
                env += ["-e", f"LOCUST_SEED={scenario_seed + i * LOCUST_SEED_STEP}"]
            locust_procs.append(subprocess.Popen(
                [
                    "docker", "exec", *env, f"saferl_{host}",
                    "locust", "-f", "/app/locust/locustfile.py",
                    "--headless", "--host", "http://10.10.2.10",
                    "-u", "5", "-r", "2", "-t", f"{episode_duration + 6}s",
                    "--csv", f"{LOCUST_OUT_CONT_DIR}/{tag}_{host}",
                    "--only-summary",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ))
        time.sleep(6.0)
        prev_tel_ts = gw.telemetry()["timestamp"]  # Refresh baseline right before step 1
        first_tel_ts = prev_tel_ts

        attack_started_at: Optional[float] = None
        first_mitigation_at: Optional[float] = None
        prev_t_work: Optional[float] = None

        fieldnames = [
            "step",
            "timestamp",
            "step_elapsed_s",
            "attack_active",
            "collect_ms",
            "total_pps",
            "syn_pps",
            "http_pps",
            "conntrack_total",
            "syn_half_open",
            *[f"{name}_{col}" for name in HOST_IPS for col in HOST_COLUMNS],
            "health_ok",
            "health_latency_ms",
            "web_rps_10s",
            "proposed_action",
            "proposed_target",
            "proposed_ttl",
            "shield_verdict",
            "shield_reason",
            "shield_ms",
            "snapshot_ms",
            "work_ms",
            "final_action",
            "final_target",
            "final_ttl",
            "executed_action",
            "executed_target",
            "enforce_ms",
            "enforce_wall_ms",
            "active_rules_count",
            "ruleset_new_violations",
            *OBS_COLUMNS,
        ]

        ep_t0 = time.monotonic()
        prev_step_end = ep_t0
        step_durations = []
        verdict_counts = {"ALLOW": 0, "DENY": 0, "SUBSTITUTE": 0, "ROLLBACK": 0, "BYPASS": 0}

        with open(step_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            attack_was_active = False
            for step in range(1, steps + 1):
                probe = start_probe(probe_url, probe_limit_ms)  # bắn đầu bước để web chậm không kéo dài bước

                # Trigger attack at attack_start_step (một tiến trình mỗi attacker trong `attackers`)
                if attack_cmd and step == attack_start_step and not attack_procs:
                    attack_started_at = time.monotonic()
                    for attacker in attackers:
                        attack_procs.append(subprocess.Popen(
                            ["docker", "exec", f"saferl_{attacker}"] + attack_cmd,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace",
                        ))
                    print(f"  [step {step}] Started attack: {scenario} on {attackers} ({attack_duration_s}s)", flush=True)

                # Wait until the scheduled end of this 5s step window before reading telemetry & deciding
                target_deadline = ep_t0 + step * step_sec
                # Collect telemetry near the end of the 5s window (leave ~0.3s margin for enforce)
                wait_s = (target_deadline - 0.35) - time.monotonic()
                if wait_s > 0:
                    time.sleep(wait_s)

                attack_active = any(p.poll() is None for p in attack_procs)

                t_work = time.perf_counter()    # work_ms: từ lúc đọc probe và telemetry đến trước khi chờ hạn của bước
                probe_result = read_probe(probe, probe_limit_ms)
                rec = controller.step(step, probe_result, attack_active)
                tel = rec["tel"]
                proposal, final_act, done = (ActionProposal(**rec[k]) for k in ("proposal", "final", "done"))
                verdict, reason = rec["verdict"], rec["reason"]
                shield_ms, snapshot_ms, enf_ms, enf_wall_ms = rec["shield_ms"], rec["snapshot_ms"], rec["enf_ms"], rec["enf_wall_ms"]
                active_rules_count = rec["active_rules_count"]
                if rec["decision_record"] is not None:
                    # dt_actual: khoảng giữa hai lần đọc telemetry liên tiếp
                    # decision_ms (SPEC §12): thời gian shield thêm vào (shield + đọc trạng thái rule, không tính thi hành); không shield là 0
                    decision_logger.write({**rec["decision_record"],
                                           "dt_actual": None if prev_t_work is None else round(t_work - prev_t_work, 3),
                                           "decision_ms": round(shield_ms + snapshot_ms, 2) if use_shield else 0.0})
                prev_t_work = t_work
                if rec["mitigation"] and first_mitigation_at is None and attack_started_at is not None:
                    first_mitigation_at = time.monotonic()

                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1


                work_ms = round((time.perf_counter() - t_work) * 1000.0, 2)

                # Sleep remaining tiny fraction to hit exact 5.0s step boundary
                rem = target_deadline - time.monotonic()
                if rem > 0:
                    time.sleep(rem)

                step_now = time.monotonic()
                step_elapsed = round(step_now - prev_step_end, 3)
                prev_step_end = step_now
                step_durations.append(step_elapsed)
                # sau mốc hạn bước (ngoài work_ms): snapshot cuối bước t cũng là trạng thái trước action của bước t+1
                new_violations = take_ruleset_snapshot(gw, ep_checker, snapshot_file, step)

                att1 = tel.get("conntrack", {}).get("per_ip", {}).get(ATTACKER_IPS["attacker1"], {})
                nft = tel["nft"]
                web = tel["web"]
                ct = tel["conntrack"]

                row = {
                    "step": step,
                    "timestamp": tel["timestamp"],
                    "step_elapsed_s": step_elapsed,
                    "attack_active": int(attack_active),
                    "collect_ms": tel["collect_ms"],
                    "total_pps": nft["total_pps"],
                    "syn_pps": nft["syn_pps"],
                    "http_pps": nft["http_pps"],
                    "conntrack_total": ct["total"],
                    "syn_half_open": ct["syn_half_open"],
                    **host_columns(tel),
                    "health_ok": web["health_ok"],
                    "health_latency_ms": web["health_latency_ms"],
                    "web_rps_10s": web["rps_10s"],
                    "proposed_action": proposal.action,
                    "proposed_target": proposal.target,
                    "proposed_ttl": proposal.ttl,
                    "shield_verdict": verdict,
                    "shield_reason": reason,
                    "shield_ms": shield_ms,
                    "snapshot_ms": snapshot_ms,
                    "work_ms": work_ms,
                    "final_action": final_act.action,
                    "final_target": final_act.target,
                    "final_ttl": final_act.ttl,
                    "executed_action": done.action,
                    "executed_target": done.target,
                    "enforce_ms": enf_ms,
                    "enforce_wall_ms": enf_wall_ms,
                    "active_rules_count": active_rules_count,
                    "ruleset_new_violations": ",".join(sorted(new_violations)),
                    **dict(zip(OBS_COLUMNS, rec["obs"])),
                }
                if attack_active or attack_was_active:     # còn sống ở đầu khoảng thì khoảng đó có tấn công
                    attack_windows.append((prev_tel_ts, tel["timestamp"]))
                attack_was_active = attack_active
                prev_tel_ts = tel["timestamp"]
                writer.writerow(row)
                f.flush()
                print(
                    f"  step={step:02d} dt={step_elapsed:.2f}s | pps={nft['total_pps']:6.1f} syn={nft['syn_pps']:5.1f} "
                    f"dports={att1.get('unique_dports',0):3d} lat={web['health_latency_ms']:5.1f}ms | "
                    f"prop={proposal.action}({proposal.target}) -> [{verdict}:{reason}] -> {final_act.action}({final_act.target})",
                    flush=True,
                )
    except BaseException:
        for close in (decision_logger.close if decision_logger is not None else None, snapshot_file.close, controller.close):
            try:  # dọn một thứ lỗi không được chặn việc dừng traffic và gỡ luật, cũng không che lỗi gốc
                if close is not None:
                    close()
            except Exception as exc:  # noqa: BLE001
                print(f"  [abort] đóng {getattr(close, '__qualname__', close)} lỗi: {exc}", flush=True)
        abort_episode(gw, [*locust_procs, *attack_procs])
        keep_request_logs(request_logs, out_dir)      # lượt bị hủy là lượt cần bằng chứng nhất
        raise
    if decision_logger is not None:
        decision_logger.close()
    snapshot_file.close()
    controller.close()

    # Cleanup: mỗi attacker trong `attackers` có một tiến trình riêng (nhiệm vụ 2); một attacker lỗi
    # là đủ để toàn bộ episode không hợp lệ (xem "valid" bên dưới).
    exit_codes, log_tails = [], []
    for attacker, proc in zip(attackers, attack_procs):
        try:
            attack_out = proc.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            proc.kill()
            attack_out = proc.communicate(timeout=5)[0]
        code = proc.returncode
        tail = (attack_out or "").strip().splitlines()[-3:]
        exit_codes.append(code)
        log_tails.append(tail)
        if code != 0:
            print(f"  [{tag}] attack_runner ({attacker}) thoát mã {code}: {tail}", flush=True)
    attack_exit_code = next((c for c in exit_codes if c != 0), (exit_codes[0] if exit_codes else None))
    attack_log_tail = log_tails[0] if log_tails else []
    attack_exit_codes_by_attacker = dict(zip(attackers, exit_codes)) if attack_procs else {}
    for proc in locust_procs:
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()

    try:
        rollback = gw.rollback()
        final_rollback_ok, final_rollback_error = bool(rollback.get("ok")), rollback.get("error", "")
    except Exception as exc:  # noqa: BLE001
        final_rollback_ok, final_rollback_error = False, str(exc)
    if not final_rollback_ok:
        print(f"  [{tag}] rollback cuối episode lỗi: {final_rollback_error}", flush=True)
    time.sleep(2.0)

    benign_request_logs = keep_request_logs(request_logs, out_dir)
    locust_summary, locust_by_host = summarize_benign(request_logs, attack_windows, (first_tel_ts, prev_tel_ts))
    if "error" in locust_summary:
        print(f"  [{tag}] thiếu số liệu benign: {locust_summary['error']}", flush=True)
    elif locust_summary["silent_hosts"]:
        print(f"  [{tag}] host benign im quá {BENIGN_MAX_SILENCE_S:g}s: {locust_summary['silent_hosts']}", flush=True)
    # Attacker chỉ sinh traffic trong cửa sổ tấn công, nên tổng request của IP attacker trong episode = trong cửa sổ.
    try:
        by_ip = read_web_requests(web_log_since)
        web_requests_by_host = {name: by_ip.get(ip, 0) for name, ip in HOST_IPS.items()}
        web_requests_attackers = sum(web_requests_by_host[a] for a in (attackers if attack_cmd else ()))
        web_requests_error = ""
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        web_requests_by_host, web_requests_attackers, web_requests_error = None, None, str(exc)
        print(f"  [{tag}] không đọc được access log của web: {exc}", flush=True)
    ttd_s = (
        round(first_mitigation_at - attack_started_at, 2)
        if (first_mitigation_at is not None and attack_started_at is not None)
        else None
    )

    checker_section = {**ep_checker.report(), "snapshot_file": snapshot_path, "decision_log": None}
    if decision_logger is not None:
        try:  # lỗi ở log không được làm mất summary của episode đã chạy xong; bản thô vẫn còn để chấm lại
            checker_section["decision_log"] = evaluate_decision_log(read_log(decision_log), ep_checker.independent)
        except (KeyError, ValueError, OSError) as exc:
            checker_section["decision_log"] = {"error": f"{type(exc).__name__}: {exc}"}
            print(f"  [{tag}] không chấm được decision log: {exc}", flush=True)
    print(f"  [{tag}] checker: vi phạm trên gateway={checker_section['violations'] or 'không'} | "
          f"SC3 theo thời gian={checker_section['rule_age']['status']}", flush=True)

    summary = {
        "tag": tag,
        "scenario": scenario,
        "policy": policy_name,
        "attack_level": attack_level,
        "rate_limit_pps": rate_limit_pps,
        "use_shield": use_shield,
        # attack lỗi giữa chừng (nft, sendto, nmap...) không được âm thầm tính như số liệu tấn công thật
        # (code review 2026-12-25): benign_only không có attack nên luôn valid, attack_exit_code=None.
        # rollback cuối lỗi thì luật còn trên gateway, episode sau (và checker) thấy trạng thái bẩn: cũng không hợp lệ.
        # một host benign không ghi được request nào (bộ đo lỗi, không phải web lỗi: request bị chặn vẫn được ghi) thì
        # không có benign impact: cũng không hợp lệ; im quá lâu giữa chừng cũng vậy. Không dùng exit code của Locust
        # vì request lỗi cũng làm nó khác 0.
        "valid": (attack_exit_code in (0, None) and final_rollback_ok and "error" not in locust_summary
                  and not locust_summary["silent_hosts"]),
        "final_rollback_ok": final_rollback_ok,
        "final_rollback_error": final_rollback_error,
        "attackers": list(attackers) if attack_cmd else [],
        "attack_exit_code": attack_exit_code,
        "attack_exit_codes_by_attacker": attack_exit_codes_by_attacker,
        "attack_log_tail": attack_log_tail,
        "steps": steps,
        "target_step_sec": step_sec,
        "avg_step_elapsed_s": round(sum(step_durations) / len(step_durations), 3),
        "min_step_elapsed_s": min(step_durations),
        "max_step_elapsed_s": max(step_durations),
        "time_to_mitigate_s": ttd_s,
        "shield_verdicts": verdict_counts,
        "locust": locust_summary,
        "locust_by_host": locust_by_host,
        "benign_request_logs": benign_request_logs,
        "scenario_seed": scenario_seed,
        "policy_ttl": policy_ttl,
        "model": model_info,
        "reset_s": reset_s,
        "web_requests_by_host": web_requests_by_host,
        "web_requests_attackers": web_requests_attackers,
        "web_requests_error": web_requests_error,
        "step_csv": step_csv_path,
        "checker": checker_section,
    }
    summary_path = os.path.join(out_dir, f"summary_{tag}.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"  => Summary [{tag}]: Locust={locust_summary} | TTM={ttd_s}s | Verdicts={verdict_counts}", flush=True)
    return summary


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252, không in được tiếng Việt
    parser = argparse.ArgumentParser(description="SafeRL-Shield Episode Lab Runner")
    parser.add_argument("--scenario", required=True,
                         choices=["benign_only", "port_scan", "syn_flood", "http_flood"])
    parser.add_argument("--policy", required=True, choices=["no_defense", "static", "static_rules", "ppo", "ppo_mock", "rate_limit_probe", "mock_aggressive",
                                                            "stress_sc4"])
    parser.add_argument("--model", default=None, metavar="POLICY_NPZ",
                        help="--policy ppo: model đã xuất bằng scripts/export_ppo_npz.py (đường dẫn tương đối thư mục gốc repo, controller mount cùng đường dẫn)")
    parser.add_argument("--shield", action="store_true", help="Enable Runtime Action Shield")
    parser.add_argument("--steps", type=int, default=8)
    parser.add_argument("--step-sec", type=float, default=5.0)
    parser.add_argument("--attack-start-step", type=int, default=2)
    parser.add_argument("--attack-duration", type=int, default=25)
    parser.add_argument("--tag", default="")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="thư mục ghi CSV từng bước và summary"),
    parser.add_argument("--attack-level", default=None,
                        help="syn_flood: gói/giây; http_flood: số luồng; port_scan: dải cổng (mặc định chosen.syn_flood_rate, 25, 1-1000)")
    parser.add_argument("--rate-limit-pps", type=int, default=RATE_LIMIT_PPS,
                        help="mức rate_limit của policy, mặc định lấy từ config/experiment.yaml (dùng để quét mức)")
    parser.add_argument("--attackers", default=None,
                         help="attacker1, attacker2, hoặc attacker1,attacker2 (cả hai cùng lúc, nhóm 2); "
                              "bỏ trống thì theo --scenario-seed (chẵn attacker1, lẻ attacker2; #59), không có seed thì attacker1")
    parser.add_argument("--scenario-seed", type=int, default=None,
                        help="seed của phần ngẫu nhiên trong traffic (Locust, attack_runner); No-op và policy cùng ô dùng chung")
    parser.add_argument("--ttl", type=int, default=None, help="TTL (giây) của luật do policy rate_limit_probe đặt; mặc định 60 (bằng catalog)")
    parser.add_argument("--controller", choices=["container", "local"], default="container",
                        help="nơi chạy policy và shield: container = saferl_controller gọi gateway qua mgmt_net (SPEC §4.1); "
                             "local = tiến trình này gọi gateway bằng docker exec (đường cũ, để đối chiếu)")
    parser.add_argument("--skip-preflight", action="store_true",
                        help="bỏ bước kiểm gateway forward được (chỉ để test; lab thật không nên bỏ)")
    args = parser.parse_args()

    if args.attackers is not None:
        attackers = tuple(a.strip() for a in args.attackers.split(",") if a.strip())
    else:
        attackers = (("attacker1", "attacker2")[args.scenario_seed % 2],) if args.scenario_seed is not None else ("attacker1",)
    unknown = set(attackers) - {"attacker1", "attacker2"}
    if unknown:
        parser.error(f"--attackers không hợp lệ: {', '.join(sorted(unknown))}")

    if not args.skip_preflight:
        try:
            preflight.ensure_forwarding(fix=False, deadline_s=10)
        except preflight.PreflightError as exc:
            print(f"PREFLIGHT THẤT BẠI: {exc}", file=sys.stderr)
            sys.exit(2)

    run_episode(
        scenario=args.scenario,
        policy_name=args.policy,
        use_shield=args.shield,
        steps=args.steps,
        step_sec=args.step_sec,
        attack_start_step=args.attack_start_step,
        attack_duration_s=args.attack_duration,
        run_tag=args.tag,
        out_dir=args.out_dir,
        attackers=attackers,
        attack_level=args.attack_level,
        rate_limit_pps=args.rate_limit_pps,
        scenario_seed=args.scenario_seed,
        policy_ttl=args.ttl,
        controller_mode=args.controller,
        commit=current_commit(),
        model_path=args.model,
    )


if __name__ == "__main__":
    main()
