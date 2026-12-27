"""SafeRL-Shield Telemetry Collector (runs on saferl_gateway).

Collects:
1. nftables counters (total_cnt, syn_cnt, http_cnt) -> pps / bps
2. conntrack table snapshot & delta -> total, syn_half_open, established, per_ip stats
3. Web server health probe (http://10.10.2.10/health) & metrics (http://10.10.99.3/metrics)

Safety constraint: NEVER runs `nft flush ruleset`. Only manages `table inet saferl_defense`.
"""

import copy
import json
import re
import subprocess
import threading
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any, Dict, List, Optional, Tuple

WEB_DATA_HEALTH_URL = "http://10.10.2.10/health"
WEB_MGMT_METRICS_URL = "http://10.10.99.3/metrics"
CLIENT_SUBNET_PREFIX = "10.10.1."
PROTECTED_WEB_IP = "10.10.2.10"
TRACKED_CLIENT_IPS = ("10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22")
# Mốc 4s của SPEC §12. Các nguồn đọc chồng nhau nên một lượt tối đa khoảng 4,5s, gọn trong Δt=5s.
READ_TIMEOUT_S = 4.0
# Health probe được chạy một mình trước, để việc đọc conntrack/metrics không làm tăng latency đo được.

COUNTER_NAMES = ("total_cnt", "syn_cnt", "http_cnt")
PER_IP_KINDS = ("tot", "syn", "http", "scan")
PER_IP_COUNTER_NAMES = tuple(
    f"ip_{ip.split('.')[-1]}_{kind}"
    for ip in TRACKED_CLIENT_IPS
    for kind in PER_IP_KINDS
)
# Counter SAU chain forward (nơi drop), chỉ để đo mitigation (SPEC §9). Observation chỉ dùng counter trước drop.
POST_COUNTER_NAMES = tuple(f"post_{name}" for name in PER_IP_COUNTER_NAMES)
PRE_COUNTER_NAMES = COUNTER_NAMES + PER_IP_COUNTER_NAMES
ALL_COUNTER_NAMES = PRE_COUNTER_NAMES + POST_COUNTER_NAMES


def _run_cmd(cmd: List[str], timeout: float = 3.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as exc:
        return -1, "", str(exc)


def ensure_nft_telemetry_setup() -> None:
    """Idempotently create table inet saferl_defense, telemetry chain (-10),
    forward chain (0), and named counters without touching any other table."""
    # 1. Ensure table exists
    _run_cmd(["nft", "add", "table", "inet", "saferl_defense"])

    # 2. Ensure named counters exist
    for cname in ALL_COUNTER_NAMES:
        _run_cmd(["nft", "add", "counter", "inet", "saferl_defense", cname])

    # 3. Ensure telemetry chain (priority -10) exists
    _run_cmd([
        "nft", "add", "chain", "inet", "saferl_defense", "telemetry",
        "{ type filter hook forward priority -10; policy accept; }",
    ])

    # 4. Ensure forward chain (priority 0) exists
    _run_cmd([
        "nft", "add", "chain", "inet", "saferl_defense", "forward",
        "{ type filter hook forward priority 0; policy accept; }",
    ])

    # 5. Populate telemetry chain rules idempotently (flush ONLY telemetry chain if rules missing)
    rc, out, _ = _run_cmd(["nft", "list", "chain", "inet", "saferl_defense", "telemetry"])
    if not (rc == 0 and all(f'"{c}"' in out or f"name {c}" in out for c in PRE_COUNTER_NAMES)):
        _run_cmd(["nft", "flush", "chain", "inet", "saferl_defense", "telemetry"])
        for rule in _aggregate_rules() + _per_ip_rules("telemetry", ""):
            _run_cmd(rule)

    # 6. Post-drop chain (priority 10, sau chain forward priority 0): gói bị drop không tới đây, nên counter ở đây
    #    đếm đúng phần còn lọt qua. Cùng bộ rule với telemetry, chỉ khác tên counter.
    _run_cmd([
        "nft", "add", "chain", "inet", "saferl_defense", "post_drop",
        "{ type filter hook forward priority 10; policy accept; }",
    ])
    rc, out, _ = _run_cmd(["nft", "list", "chain", "inet", "saferl_defense", "post_drop"])
    if not (rc == 0 and all(f'"{c}"' in out or f"name {c}" in out for c in POST_COUNTER_NAMES)):
        _run_cmd(["nft", "flush", "chain", "inet", "saferl_defense", "post_drop"])
        for rule in _per_ip_rules("post_drop", "post_"):
            _run_cmd(rule)


def _aggregate_rules() -> List[List[str]]:
    """Ba counter gộp cả client_net (chỉ ở chain telemetry)."""
    base = ["nft", "add", "rule", "inet", "saferl_defense", "telemetry",
            "ip", "saddr", "10.10.1.0/24", "ip", "daddr", PROTECTED_WEB_IP]
    return [
        base + ["counter", "name", "total_cnt"],
        base + ["tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn", "counter", "name", "syn_cnt"],
        base + ["tcp", "dport", "80", "counter", "name", "http_cnt"],
    ]


def _per_ip_rules(chain: str, prefix: str) -> List[List[str]]:
    rules: List[List[str]] = []
    for ip in TRACKED_CLIENT_IPS:
        oct4 = ip.split(".")[-1]
        base = ["nft", "add", "rule", "inet", "saferl_defense", chain, "ip", "saddr", ip, "ip", "daddr", PROTECTED_WEB_IP]
        rules.extend([
            base + ["counter", "name", f"{prefix}ip_{oct4}_tot"],
            base + ["tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn", "counter", "name", f"{prefix}ip_{oct4}_syn"],
            base + ["tcp", "dport", "80", "counter", "name", f"{prefix}ip_{oct4}_http"],
            base + ["tcp", "dport", "!=", "80", "tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn",
                    "counter", "name", f"{prefix}ip_{oct4}_scan"],
        ])
    return rules


class TelemetryCollector:
    """Thread-safe collector computing deltas across snapshots."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Giá trị đọc được lần gần nhất: nguồn nào đọc lỗi thì trả lại giá trị này kèm cờ ok = False (SPEC §5).
        self._prev_ts: Optional[float] = None
        self._counters: Dict[str, Tuple[int, int]] = {name: (0, 0) for name in ALL_COUNTER_NAMES}
        self._rates, self._deltas, self._ip_rates = self._zero_rates()
        self._post_rates, self._post_deltas = self._zero_post()
        self._conntrack: Dict[str, Any] = {
            "total": 0, "syn_half_open": 0, "established": 0, "time_wait": 0, "unreplied": 0, "per_ip": {},
        }
        self._prev_conntrack_total: Optional[int] = None
        self._metrics: Dict[str, Any] = {"total_requests": 0, "rps_10s": 0.0, "login_failed": 0}
        self._prev_web_total_reqs: Optional[int] = None
        self._requests_delta = 0
        # Health probe và /metrics của web đọc ở nền (web quá tải thì mỗi cái mất 0,6-0,85s): bước chỉ lấy kết quả lần
        # đọc đã xong trước đó, nên dữ liệu web trễ tối đa một bước (báo ở `metrics_age_s`, `health_age_s`).
        self._web_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="web-read")
        self._web_future: Optional[Future] = None
        self._metrics_ok = False
        self._health: Dict[str, Any] = {"health_ok": 0, "health_latency_ms": 0.0}   # chưa có lần probe nào xong: không báo web sống
        self._web_read_at: Optional[float] = None        # lúc bắt đầu lần đọc đã tạo ra giá trị đang hiển thị
        ensure_nft_telemetry_setup()

    @staticmethod
    def _zero_rates():
        rates, deltas = {}, {}
        for name in COUNTER_NAMES:
            prefix = name.replace("_cnt", "")
            rates[f"{prefix}_pps"] = rates[f"{prefix}_bps"] = 0.0
            deltas[name] = {"packets": 0, "bytes": 0}
        ip_rates = {ip: {f"{kind}_pps": 0.0 for kind in ("tot", "syn", "http", "scan")} for ip in TRACKED_CLIENT_IPS}
        return rates, deltas, ip_rates

    @staticmethod
    def _zero_post():
        rates = {ip: {f"{kind}_pps": 0.0 for kind in PER_IP_KINDS} for ip in TRACKED_CLIENT_IPS}
        deltas = {ip: {kind: 0 for kind in PER_IP_KINDS} for ip in TRACKED_CLIENT_IPS}
        return rates, deltas

    def _read_nft_counters(self) -> Optional[Dict[str, Tuple[int, int]]]:
        """Read named counters from table inet saferl_defense. None nếu không đọc đủ."""
        rc, out, _ = _run_cmd(["nft", "-j", "list", "counters", "table", "inet", "saferl_defense"])
        if rc == 0 and out.strip():
            try:
                result = {}
                for item in json.loads(out).get("nftables", []):
                    c = item.get("counter")
                    if c and c.get("name") in ALL_COUNTER_NAMES:
                        result[c["name"]] = (int(c.get("packets", 0)), int(c.get("bytes", 0)))
                if len(result) == len(ALL_COUNTER_NAMES):
                    return result
            except Exception:
                pass

        # Fallback text parsing
        rc, out, _ = _run_cmd(["nft", "list", "counters", "table", "inet", "saferl_defense"])
        if rc != 0:
            return None
        result = {}
        for name in ALL_COUNTER_NAMES:
            m = re.search(
                rf"counter\s+{name}\s*\{{[^}}]*packets\s+(\d+)\s+bytes\s+(\d+)",
                out,
                re.DOTALL,
            )
            if m:
                result[name] = (int(m.group(1)), int(m.group(2)))
        return result if len(result) == len(ALL_COUNTER_NAMES) else None

    def _read_conntrack(self) -> Optional[Dict[str, Any]]:
        """Parse conntrack -L -d 10.10.2.10 for client_net -> protected web server flows. None nếu đọc lỗi."""
        rc, out, _ = _run_cmd(["conntrack", "-L", "-d", PROTECTED_WEB_IP], timeout=READ_TIMEOUT_S)
        if rc != 0:
            return None
        total = 0
        syn_half_open = 0
        established = 0
        time_wait = 0
        unreplied = 0

        per_ip_raw: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {
                "total_conns": 0,
                "dports": set(),
                "syn_conns": 0,
                "established_conns": 0,
                "http_conns": 0,
                "unreplied_conns": 0,
            }
        )

        if out:
            src_re = re.compile(r"\bsrc=([0-9.]+)")
            dst_re = re.compile(r"\bdst=([0-9.]+)")
            dport_re = re.compile(r"\bdport=(\d+)")
            for line in out.splitlines():
                src_m = src_re.search(line)
                dst_m = dst_re.search(line)
                if not src_m or not dst_m:
                    continue
                src_ip = src_m.group(1)
                dst_ip = dst_m.group(1)
                if not src_ip.startswith(CLIENT_SUBNET_PREFIX) or dst_ip != PROTECTED_WEB_IP:
                    continue

                total += 1
                ip_entry = per_ip_raw[src_ip]
                ip_entry["total_conns"] += 1

                dport_m = dport_re.search(line)
                dport = int(dport_m.group(1)) if dport_m else -1
                if dport > 0:
                    ip_entry["dports"].add(dport)
                if dport == 80:
                    ip_entry["http_conns"] += 1

                if "SYN_SENT" in line or "SYN_RECV" in line:
                    syn_half_open += 1
                    ip_entry["syn_conns"] += 1
                elif "ESTABLISHED" in line:
                    established += 1
                    ip_entry["established_conns"] += 1
                elif "TIME_WAIT" in line:
                    time_wait += 1

                if "[UNREPLIED]" in line:
                    unreplied += 1
                    ip_entry["unreplied_conns"] += 1

        per_ip: Dict[str, Dict[str, int]] = {}
        for ip, info in sorted(per_ip_raw.items()):
            per_ip[ip] = {
                "total_conns": info["total_conns"],
                "unique_dports": len(info["dports"]),
                "syn_conns": info["syn_conns"],
                "established_conns": info["established_conns"],
                "http_conns": info["http_conns"],
                "unreplied_conns": info["unreplied_conns"],
            }

        return {
            "total": total,
            "syn_half_open": syn_half_open,
            "established": established,
            "time_wait": time_wait,
            "unreplied": unreplied,
            "per_ip": per_ip,
        }

    def _probe_web_health(self) -> Dict[str, Any]:
        """Probe /health over dmz_net."""
        health_ok = 0
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(WEB_DATA_HEALTH_URL, timeout=READ_TIMEOUT_S) as resp:
                if resp.status == 200:
                    resp.read()
                    health_ok = 1
        except Exception:
            pass
        return {"health_ok": health_ok, "health_latency_ms": round((time.perf_counter() - t0) * 1000.0, 2)}

    def _read_web_metrics(self) -> Optional[Dict[str, Any]]:
        """Read /metrics over mgmt_net. None nếu đọc lỗi."""
        try:
            with urllib.request.urlopen(WEB_MGMT_METRICS_URL, timeout=READ_TIMEOUT_S) as resp:
                if resp.status == 200:
                    body = json.loads(resp.read().decode("utf-8"))
                    return {
                        "total_requests": int(body.get("total_requests", 0)),
                        "rps_10s": float(body.get("rps_10s", 0.0)),
                        "login_failed": int(body.get("login_failed", 0)),
                    }
        except Exception:
            pass
        return None

    def _update_rates(self, counters: Dict[str, Tuple[int, int]], dt: float) -> None:
        """dt tính từ lần đọc counter thành công trước, nên lượt đọc lỗi ở giữa không làm vọt tốc độ."""
        self._rates, self._deltas, self._ip_rates = self._zero_rates()
        self._post_rates, self._post_deltas = self._zero_post()
        if self._prev_ts is not None and dt > 0.05:
            for name in COUNTER_NAMES:
                dp = max(0, counters[name][0] - self._counters[name][0])
                db = max(0, counters[name][1] - self._counters[name][1])
                prefix = name.replace("_cnt", "")
                self._rates[f"{prefix}_pps"] = round(dp / dt, 2)
                self._rates[f"{prefix}_bps"] = round(db / dt, 2)
                self._deltas[name] = {"packets": dp, "bytes": db}
            for ip in TRACKED_CLIENT_IPS:
                oct4 = ip.split(".")[-1]
                for kind in ("tot", "syn", "http", "scan"):
                    cname = f"ip_{oct4}_{kind}"
                    dp = max(0, counters[cname][0] - self._counters[cname][0])
                    self._ip_rates[ip][f"{kind}_pps"] = round(dp / dt, 2)
                    post = f"post_{cname}"
                    dp_post = max(0, counters[post][0] - self._counters[post][0])
                    self._post_rates[ip][f"{kind}_pps"] = round(dp_post / dt, 2)
                    self._post_deltas[ip][kind] = dp_post
        self._counters = counters

    def wait_pending_web_reads(self, timeout: Optional[float] = None) -> None:
        """Chờ lần đọc web (health rồi /metrics) đang chạy nền xong; kết quả được lấy ở lần collect() sau."""
        fut = self._web_future
        if fut is not None:
            try:
                fut.result(timeout)
            except FutureTimeout:
                pass

    def _web_job(self) -> Tuple[float, Dict[str, Any], Optional[Dict[str, Any]]]:
        """Nối tiếp health rồi /metrics để lần đọc này không làm nhiễu độ trễ của lần probe."""
        launched_at = time.time()
        health = self._probe_web_health()
        return launched_at, health, self._read_web_metrics()

    def _take_finished_web_reads(self) -> None:
        """Lấy kết quả lần đọc web đã xong (gọi khi đang giữ self._lock). /metrics lỗi thì giữ giá trị trước."""
        fut = self._web_future
        if fut is None or not fut.done():
            return
        self._web_future = None
        launched_at, health, metrics = fut.result()
        self._health = health
        self._web_read_at = launched_at
        self._metrics_ok = metrics is not None
        if metrics is not None:
            if self._prev_web_total_reqs is not None:
                self._requests_delta = max(0, metrics["total_requests"] - self._prev_web_total_reqs)
            self._prev_web_total_reqs = metrics["total_requests"]
            self._metrics = metrics

    def collect(self) -> Dict[str, Any]:
        """Collect one complete telemetry snapshot with rates and deltas."""
        t_start = time.perf_counter()
        counters = self._read_nft_counters()
        now = time.time()  # mốc của counter, không tính thời gian chờ các nguồn đọc sau
        with self._lock:
            self._take_finished_web_reads()
            if self._web_future is None:                # còn lần đọc chưa xong thì không chồng thêm
                self._web_future = self._web_pool.submit(self._web_job)
        ct_read = self._read_conntrack()

        with self._lock:
            dt = (now - self._prev_ts) if self._prev_ts is not None else 0.0
            if counters is not None:
                self._update_rates(counters, dt)
                self._prev_ts = now

            if ct_read is not None:
                self._conntrack = ct_read
            ct = copy.deepcopy(self._conntrack)
            for ip in TRACKED_CLIENT_IPS:
                entry = ct["per_ip"].setdefault(ip, {
                    "total_conns": 0,
                    "unique_dports": 0,
                    "syn_conns": 0,
                    "established_conns": 0,
                    "http_conns": 0,
                    "unreplied_conns": 0,
                })
                entry.update(self._ip_rates[ip])
            ct_delta = (
                ct["total"] - self._prev_conntrack_total
                if self._prev_conntrack_total is not None
                else 0
            )
            if ct_read is not None:
                self._prev_conntrack_total = ct["total"]

            nft = {
                "ok": counters is not None,
                "counters": {
                    k: {"packets": self._counters[k][0], "bytes": self._counters[k][1]} for k in COUNTER_NAMES
                },
                "deltas": dict(self._deltas),
                **self._rates,
            }
            post_drop = {
                "ok": counters is not None,
                "per_ip": copy.deepcopy(self._post_rates),
                "deltas": copy.deepcopy(self._post_deltas),
            }
            age_s = None if self._web_read_at is None else round(now - self._web_read_at, 2)
            web = {
                **self._health,
                **self._metrics,
                "metrics_ok": int(self._metrics_ok),
                "metrics_age_s": age_s,
                "health_age_s": age_s,
                "requests_delta": self._requests_delta,
            }

        collect_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

        return {
            "timestamp": round(now, 3),
            "dt_sec": round(dt, 3),
            "collect_ms": collect_ms,
            "nft": nft,
            "conntrack": {
                **ct,
                "ok": ct_read is not None,
                "delta": ct_delta,
            },
            "web": web,
            "post_drop": post_drop,
        }
