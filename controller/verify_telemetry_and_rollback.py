"""Step 3 Verification Script:
1. Run 60s mixed scenario (Benign + Port Scan + SYN Flood + HTTP Flood) and export Telemetry CSV.
2. Test Enforcement (rate_limit + block_ip) -> capture `nft list ruleset` -> Rollback -> capture `nft list ruleset`
   and verify `chain forward` is clean, `chain telemetry` counters persist, and `table ip nat` is intact.
"""

import csv
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_client import GatewayClient

OUT_DIR = "/home/b1b0y/saferl_shield/outputs/pilot_day1"


def docker_exec_bg(container: str, cmd: list) -> subprocess.Popen:
    return subprocess.Popen(
        ["docker", "exec", container] + cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def capture_nft_ruleset(filepath: str) -> str:
    proc = subprocess.run(
        ["docker", "exec", "saferl_gateway", "nft", "-a", "list", "ruleset"],
        capture_output=True,
        text=True,
        check=True,
    )
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(proc.stdout)
    return proc.stdout


def run_telemetry_1min(gw: GatewayClient) -> str:
    print("=== [3A] Running 60s Telemetry Capture (Benign + Staggered Attacks) ===", flush=True)
    gw.rollback()
    # Prime previous snapshot so first logged row has clean deltas
    gw.telemetry()

    csv_path = os.path.join(OUT_DIR, "telemetry_1min_sample.csv")
    fieldnames = [
        "sample_idx",
        "elapsed_s",
        "phase",
        "dt_sec",
        "collect_ms",
        "total_pps",
        "total_bps",
        "syn_pps",
        "syn_bps",
        "http_pps",
        "http_bps",
        "conntrack_total",
        "conntrack_delta",
        "syn_half_open",
        "established",
        "health_ok",
        "health_latency_ms",
        "web_rps_10s",
        "web_requests_delta",
        "attacker1_conns",
        "attacker1_unique_dports",
        "attacker1_syn_conns",
        "benign1_conns",
        "per_ip_json",
    ]

    # Start 60s benign traffic
    locust_proc = docker_exec_bg(
        "saferl_benign1",
        [
            "locust",
            "-f", "/app/locust/locustfile.py",
            "--headless",
            "--host", "http://10.10.2.10",
            "-u", "5", "-r", "1", "-t", "60s",
            "--only-summary",
        ],
    )

    attack_procs = []
    started_phases = set()
    t0 = time.monotonic()

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        sample_idx = 0
        while True:
            elapsed = time.monotonic() - t0
            if elapsed >= 60.0:
                break

            # Schedule staggered attacks on attacker1
            if elapsed < 10.0:
                phase = "benign_only"
            elif elapsed < 25.0:
                phase = "port_scan"
                if "port_scan" not in started_phases:
                    started_phases.add("port_scan")
                    print(f"  [t={elapsed:.1f}s] Starting port_scan (15s)...", flush=True)
                    attack_procs.append(
                        docker_exec_bg(
                            "saferl_attacker1",
                            ["python3", "/app/attack_runner.py", "--type", "port_scan", "--duration", "15", "--ports", "1-500"],
                        )
                    )
            elif elapsed < 40.0:
                phase = "syn_flood"
                if "syn_flood" not in started_phases:
                    started_phases.add("syn_flood")
                    print(f"  [t={elapsed:.1f}s] Starting syn_flood (15s)...", flush=True)
                    attack_procs.append(
                        docker_exec_bg(
                            "saferl_attacker1",
                            ["python3", "/app/attack_runner.py", "--type", "syn_flood", "--duration", "15", "--rate", "50"],
                        )
                    )
            elif elapsed < 55.0:
                phase = "http_flood"
                if "http_flood" not in started_phases:
                    started_phases.add("http_flood")
                    print(f"  [t={elapsed:.1f}s] Starting http_flood (15s)...", flush=True)
                    attack_procs.append(
                        docker_exec_bg(
                            "saferl_attacker1",
                            ["python3", "/app/attack_runner.py", "--type", "http_flood", "--duration", "15", "--concurrency", "20"],
                        )
                    )
            else:
                phase = "cooldown"

            snap = gw.telemetry()
            sample_idx += 1
            nft = snap["nft"]
            ct = snap["conntrack"]
            web = snap["web"]
            per_ip = ct.get("per_ip", {})
            att1 = per_ip.get("10.10.1.21", {})
            ben1 = per_ip.get("10.10.1.11", {})

            writer.writerow({
                "sample_idx": sample_idx,
                "elapsed_s": round(elapsed, 2),
                "phase": phase,
                "dt_sec": snap["dt_sec"],
                "collect_ms": snap["collect_ms"],
                "total_pps": nft["total_pps"],
                "total_bps": nft["total_bps"],
                "syn_pps": nft["syn_pps"],
                "syn_bps": nft["syn_bps"],
                "http_pps": nft["http_pps"],
                "http_bps": nft["http_bps"],
                "conntrack_total": ct["total"],
                "conntrack_delta": ct["delta"],
                "syn_half_open": ct["syn_half_open"],
                "established": ct["established"],
                "health_ok": web["health_ok"],
                "health_latency_ms": web["health_latency_ms"],
                "web_rps_10s": web["rps_10s"],
                "web_requests_delta": web["requests_delta"],
                "attacker1_conns": att1.get("total_conns", 0),
                "attacker1_unique_dports": att1.get("unique_dports", 0),
                "attacker1_syn_conns": att1.get("syn_conns", 0),
                "benign1_conns": ben1.get("total_conns", 0),
                "per_ip_json": json.dumps(per_ip),
            })
            f.flush()

            # Sample every ~2.5s
            next_target = t0 + sample_idx * 2.5
            sleep_for = next_target - time.monotonic()
            if sleep_for > 0:
                time.sleep(sleep_for)

    for p in attack_procs:
        p.wait(timeout=10)
    locust_proc.wait(timeout=15)
    print(f"  Saved {sample_idx} telemetry rows to {csv_path}", flush=True)
    return csv_path


def run_enforce_and_rollback_check(gw: GatewayClient) -> dict:
    print("=== [3B] Verifying Enforcement & Rollback + Docker NAT Safety ===", flush=True)
    gw.rollback()
    before_path = os.path.join(OUT_DIR, "nft_before_enforce.txt")
    after_enforce_path = os.path.join(OUT_DIR, "nft_after_enforce.txt")
    after_rollback_path = os.path.join(OUT_DIR, "nft_after_rollback.txt")

    before_txt = capture_nft_ruleset(before_path)

    r1 = gw.enforce(action="rate_limit", target="10.10.1.21", ttl=30, rate=5, burst=10)
    r2 = gw.enforce(action="block_ip", target="10.10.1.22", ttl=30)
    after_enforce_txt = capture_nft_ruleset(after_enforce_path)

    rb = gw.rollback()
    after_rollback_txt = capture_nft_ruleset(after_rollback_path)

    checks = {
        "enforce_rate_limit_ok": r1.get("ok", False),
        "enforce_block_ip_ok": r2.get("ok", False),
        "rules_present_after_enforce": (
            "saferl:rate_limit:10.10.1.21" in after_enforce_txt
            and "saferl:block_ip:10.10.1.22" in after_enforce_txt
        ),
        "rollback_ok": rb.get("ok", False),
        "rules_cleared_after_rollback": (
            "saferl:rate_limit:10.10.1.21" not in after_rollback_txt
            and "saferl:block_ip:10.10.1.22" not in after_rollback_txt
        ),
        "telemetry_chain_intact": (
            "chain telemetry" in after_rollback_txt and "total_cnt" in after_rollback_txt
        ),
        "docker_nat_table_intact": "table ip nat" in after_rollback_txt,
        "enforce_ms": [r1.get("enforce_ms"), r2.get("enforce_ms")],
        "rollback_ms": rb.get("rollback_ms"),
    }
    print(json.dumps(checks, indent=2), flush=True)
    with open(os.path.join(OUT_DIR, "rollback_verification.json"), "w", encoding="utf-8") as f:
        json.dump(checks, f, indent=2)
    return checks


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    gw = GatewayClient()
    print("Gateway health:", gw.health(), flush=True)
    run_telemetry_1min(gw)
    checks = run_enforce_and_rollback_check(gw)
    assert all(
        checks[k]
        for k in (
            "enforce_rate_limit_ok",
            "enforce_block_ip_ok",
            "rules_present_after_enforce",
            "rollback_ok",
            "rules_cleared_after_rollback",
            "telemetry_chain_intact",
            "docker_nat_table_intact",
        )
    ), f"Verification failed: {checks}"
    print("=== Step 3 Verification PASSED ===", flush=True)


if __name__ == "__main__":
    main()
