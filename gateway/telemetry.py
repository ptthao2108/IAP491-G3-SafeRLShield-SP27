"""SafeRL-Shield Telemetry Collector (runs on saferl_gateway).

Collects:
1. nftables counters (total_cnt, syn_cnt, http_cnt) -> pps / bps
2. conntrack table snapshot & delta -> total, syn_half_open, established, per_ip stats
3. Web server health probe (http://10.10.2.10/health) & metrics (http://10.10.99.3/metrics)

Safety constraint: NEVER runs `nft flush ruleset`. Only manages `table inet saferl_defense`.
"""

import json
import re
import subprocess
import threading
import time
import urllib.request
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

WEB_DATA_HEALTH_URL = "http://10.10.2.10/health"
WEB_MGMT_METRICS_URL = "http://10.10.99.3/metrics"
CLIENT_SUBNET_PREFIX = "10.10.1."
PROTECTED_WEB_IP = "10.10.2.10"
TRACKED_CLIENT_IPS = ("10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22")

COUNTER_NAMES = ("total_cnt", "syn_cnt", "http_cnt")
PER_IP_COUNTER_NAMES = tuple(
    f"ip_{ip.split('.')[-1]}_{kind}"
    for ip in TRACKED_CLIENT_IPS
    for kind in ("tot", "syn", "http", "scan")
)
ALL_COUNTER_NAMES = COUNTER_NAMES + PER_IP_COUNTER_NAMES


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
    if rc == 0 and all(f'"{c}"' in out or f"name {c}" in out for c in ALL_COUNTER_NAMES):
        return

    _run_cmd(["nft", "flush", "chain", "inet", "saferl_defense", "telemetry"])
    rules = [
        [
            "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
            "ip", "saddr", "10.10.1.0/24", "ip", "daddr", PROTECTED_WEB_IP,
            "counter", "name", "total_cnt",
        ],
        [
            "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
            "ip", "saddr", "10.10.1.0/24", "ip", "daddr", PROTECTED_WEB_IP,
            "tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn",
            "counter", "name", "syn_cnt",
        ],
        [
            "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
            "ip", "saddr", "10.10.1.0/24", "ip", "daddr", PROTECTED_WEB_IP,
            "tcp", "dport", "80",
            "counter", "name", "http_cnt",
        ],
    ]
    for ip in TRACKED_CLIENT_IPS:
        oct4 = ip.split(".")[-1]
        rules.extend([
            [
                "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
                "ip", "saddr", ip, "ip", "daddr", PROTECTED_WEB_IP,
                "counter", "name", f"ip_{oct4}_tot",
            ],
            [
                "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
                "ip", "saddr", ip, "ip", "daddr", PROTECTED_WEB_IP,
                "tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn",
                "counter", "name", f"ip_{oct4}_syn",
            ],
            [
                "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
                "ip", "saddr", ip, "ip", "daddr", PROTECTED_WEB_IP,
                "tcp", "dport", "80",
                "counter", "name", f"ip_{oct4}_http",
            ],
            [
                "nft", "add", "rule", "inet", "saferl_defense", "telemetry",
                "ip", "saddr", ip, "ip", "daddr", PROTECTED_WEB_IP,
                "tcp", "dport", "!=", "80",
                "tcp", "flags", "&", "(fin|syn|rst|ack)", "==", "syn",
                "counter", "name", f"ip_{oct4}_scan",
            ],
        ])
    for rule in rules:
        _run_cmd(rule)


class TelemetryCollector:
    """Thread-safe collector computing deltas across snapshots."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev_ts: Optional[float] = None
        self._prev_counters: Dict[str, Tuple[int, int]] = {}
        self._prev_conntrack_total: Optional[int] = None
        self._prev_web_total_reqs: Optional[int] = None
        ensure_nft_telemetry_setup()

    def _read_nft_counters(self) -> Dict[str, Tuple[int, int]]:
        """Read named counters from table inet saferl_defense."""
        result = {name: (0, 0) for name in ALL_COUNTER_NAMES}
        rc, out, _ = _run_cmd(["nft", "-j", "list", "counters", "table", "inet", "saferl_defense"])
        if rc == 0 and out.strip():
            try:
                data = json.loads(out)
                for item in data.get("nftables", []):
                    c = item.get("counter")
                    if c and c.get("name") in result:
                        result[c["name"]] = (int(c.get("packets", 0)), int(c.get("bytes", 0)))
                return result
            except Exception:
                pass

        # Fallback text parsing
        rc, out, _ = _run_cmd(["nft", "list", "counters", "table", "inet", "saferl_defense"])
        if rc == 0:
            for name in ALL_COUNTER_NAMES:
                m = re.search(
                    rf"counter\s+{name}\s*\{{[^}}]*packets\s+(\d+)\s+bytes\s+(\d+)",
                    out,
                    re.DOTALL,
                )
                if m:
                    result[name] = (int(m.group(1)), int(m.group(2)))
        return result

    def _read_conntrack(self) -> Dict[str, Any]:
        """Parse conntrack -L -d 10.10.2.10 for client_net -> protected web server flows."""
        rc, out, _ = _run_cmd(["conntrack", "-L", "-d", PROTECTED_WEB_IP], timeout=2.0)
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

        if rc == 0 and out:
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
        """Probe /health over dmz_net and /metrics over mgmt_net."""
        health_ok = 0
        health_latency_ms = -1.0
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(WEB_DATA_HEALTH_URL, timeout=1.0) as resp:
                if resp.status == 200:
                    resp.read()
                    health_ok = 1
                health_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        except Exception:
            health_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        metrics = {"total_requests": 0, "rps_10s": 0.0, "login_failed": 0, "metrics_ok": 0}
        try:
            with urllib.request.urlopen(WEB_MGMT_METRICS_URL, timeout=1.0) as resp:
                if resp.status == 200:
                    body = json.loads(resp.read().decode("utf-8"))
                    metrics["total_requests"] = int(body.get("total_requests", 0))
                    metrics["rps_10s"] = float(body.get("rps_10s", 0.0))
                    metrics["login_failed"] = int(body.get("login_failed", 0))
                    metrics["metrics_ok"] = 1
        except Exception:
            pass

        return {
            "health_ok": health_ok,
            "health_latency_ms": health_latency_ms,
            **metrics,
        }

    def collect(self) -> Dict[str, Any]:
        """Collect one complete telemetry snapshot with rates and deltas."""
        t_start = time.perf_counter()
        counters = self._read_nft_counters()
        ct = self._read_conntrack()
        web = self._probe_web_health()
        now = time.time()

        with self._lock:
            dt = (now - self._prev_ts) if self._prev_ts is not None else 0.0
            rates: Dict[str, float] = {}
            deltas: Dict[str, Dict[str, int]] = {}

            for name in COUNTER_NAMES:
                pkts, byt = counters[name]
                if self._prev_ts is not None and dt > 0.05:
                    prev_pkts, prev_byt = self._prev_counters.get(name, (pkts, byt))
                    dp = max(0, pkts - prev_pkts)
                    db = max(0, byt - prev_byt)
                    prefix = name.replace("_cnt", "")
                    rates[f"{prefix}_pps"] = round(dp / dt, 2)
                    rates[f"{prefix}_bps"] = round(db / dt, 2)
                    deltas[name] = {"packets": dp, "bytes": db}
                else:
                    prefix = name.replace("_cnt", "")
                    rates[f"{prefix}_pps"] = 0.0
                    rates[f"{prefix}_bps"] = 0.0
                    deltas[name] = {"packets": 0, "bytes": 0}

            # Merge per-IP nft packet rates into conntrack per_ip dictionary
            for ip in TRACKED_CLIENT_IPS:
                oct4 = ip.split(".")[-1]
                ip_rates = {}
                for kind in ("tot", "syn", "http", "scan"):
                    cname = f"ip_{oct4}_{kind}"
                    pkts, _ = counters[cname]
                    if self._prev_ts is not None and dt > 0.05:
                        prev_pkts, _ = self._prev_counters.get(cname, (pkts, 0))
                        dp = max(0, pkts - prev_pkts)
                        ip_rates[f"{kind}_pps"] = round(dp / dt, 2)
                    else:
                        ip_rates[f"{kind}_pps"] = 0.0
                if ip not in ct["per_ip"]:
                    ct["per_ip"][ip] = {
                        "total_conns": 0,
                        "unique_dports": 0,
                        "syn_conns": 0,
                        "established_conns": 0,
                        "http_conns": 0,
                        "unreplied_conns": 0,
                    }
                ct["per_ip"][ip].update(ip_rates)

            ct_delta = (
                ct["total"] - self._prev_conntrack_total
                if self._prev_conntrack_total is not None
                else 0
            )
            web_req_delta = (
                max(0, web["total_requests"] - self._prev_web_total_reqs)
                if self._prev_web_total_reqs is not None and web["metrics_ok"]
                else 0
            )

            self._prev_ts = now
            self._prev_counters = counters
            self._prev_conntrack_total = ct["total"]
            if web["metrics_ok"]:
                self._prev_web_total_reqs = web["total_requests"]

        collect_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

        return {
            "timestamp": round(now, 3),
            "dt_sec": round(dt, 3),
            "collect_ms": collect_ms,
            "nft": {
                "counters": {k: {"packets": counters[k][0], "bytes": counters[k][1]} for k in COUNTER_NAMES},
                "deltas": deltas,
                **rates,
            },
            "conntrack": {
                **ct,
                "delta": ct_delta,
            },
            "web": {
                **web,
                "requests_delta": web_req_delta,
            },
        }
