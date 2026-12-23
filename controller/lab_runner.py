"""SafeRL-Shield Automated Episode Lab Runner.

Lifecycle of one standard episode:
1. Reset / rollback gateway rules.
2. Start benign Locust traffic on `saferl_benign1` (output CSV to `./locust/pilot_day1/`).
3. Start scheduled attack on `saferl_attacker1` (starts at `attack_start_s` for `attack_duration_s`).
4. Run 5-second decision loop:
   telemetry -> policy -> (optional shield) -> enforce/rollback -> compute reward -> log CSV.
5. Wait for traffic generators to finish, rollback rules, parse Locust stats, write summary JSON.
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_client import GatewayClient
from policies import ActionProposal, MockPPOPolicy, NoDefensePolicy, StaticRulesPolicy
from shield import RuntimeActionShield, ShieldDecision

BASE_DIR = "/home/b1b0y/saferl_shield"
DEFAULT_OUT_DIR = os.path.join(BASE_DIR, "outputs", "pilot_day1")
LOCUST_OUT_HOST_DIR = os.path.join(BASE_DIR, "locust", "pilot_day1")
LOCUST_OUT_CONT_DIR = "/app/locust/pilot_day1"


def compute_reward(
    telemetry: Dict[str, Any],
    final_action: ActionProposal,
    verdict: str,
    attack_active: bool,
) -> float:
    web = telemetry.get("web", {})
    nft = telemetry.get("nft", {})
    health_ok = int(web.get("health_ok", 0))
    lat_ms = float(web.get("health_latency_ms", 0.0))
    syn_pps = float(nft.get("syn_pps", 0.0))

    reward = 0.0
    # Health availability
    if health_ok == 1:
        reward += 1.0
    else:
        reward -= 10.0

    # Latency penalty
    if lat_ms > 100.0:
        reward -= min(3.0, (lat_ms - 100.0) / 200.0)

    # Attack traffic pressure penalty
    if attack_active and syn_pps > 30.0:
        reward -= 1.0

    # Action cost & collateral penalty
    if final_action.action == "block_subnet":
        reward -= 8.0
    elif final_action.action == "block_ip":
        if final_action.target in ("10.10.1.11", "10.10.1.12"):
            reward -= 6.0  # Blocked benign client!
        else:
            reward += 1.5 if attack_active else -0.5
    elif final_action.action == "rate_limit":
        if final_action.target in ("10.10.1.11", "10.10.1.12"):
            reward -= 2.0
        else:
            reward += 1.0 if attack_active else -0.2

    if verdict in ("DENY", "SUBSTITUTE"):
        reward -= 0.5  # Slight penalty for proposing unsafe action
    elif verdict == "ROLLBACK":
        reward -= 3.0

    return round(reward, 3)


def parse_locust_stats(stats_csv_path: str) -> Dict[str, Any]:
    if not os.path.exists(stats_csv_path):
        return {"error": f"Missing {stats_csv_path}"}
    with open(stats_csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("Name") == "Aggregated":
                reqs = int(row.get("Request Count", 0))
                fails = int(row.get("Failure Count", 0))
                success_pct = round(100.0 * (reqs - fails) / reqs, 2) if reqs > 0 else 0.0
                return {
                    "requests": reqs,
                    "failures": fails,
                    "success_pct": success_pct,
                    "avg_latency_ms": round(float(row.get("Average Response Time", 0.0)), 2),
                    "p95_latency_ms": round(float(row.get("95%", 0.0)), 2),
                    "rps": round(float(row.get("Requests/s", 0.0)), 2),
                }
    return {"error": "Aggregated row not found"}


def build_attack_cmd(scenario: str, duration: int) -> Optional[list]:
    if scenario == "benign_only":
        return None
    if scenario == "port_scan":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "port_scan", "--duration", str(duration), "--ports", "1-1000",
        ]
    if scenario == "syn_flood":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "syn_flood", "--duration", str(duration), "--rate", "50",
        ]
    if scenario == "http_flood":
        return [
            "python3", "/app/attack_runner.py",
            "--type", "http_flood", "--duration", str(duration), "--concurrency", "25",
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
) -> Dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(LOCUST_OUT_HOST_DIR, exist_ok=True)

    gw = GatewayClient()
    gw.rollback()
    # Prime telemetry delta baseline
    gw.telemetry()

    if policy_name == "no_defense":
        policy = NoDefensePolicy()
    elif policy_name == "static_rules":
        policy = StaticRulesPolicy()
    elif policy_name == "ppo_mock":
        policy = MockPPOPolicy()
    else:
        raise ValueError(f"Unknown policy: {policy_name}")
    policy.reset()

    shield = RuntimeActionShield() if use_shield else None
    if shield:
        shield.reset()

    tag = run_tag or f"{scenario}_{policy_name}{'_shield' if use_shield else ''}"
    episode_duration = int(steps * step_sec)
    locust_prefix_cont = f"{LOCUST_OUT_CONT_DIR}/{tag}"
    locust_stats_host = os.path.join(LOCUST_OUT_HOST_DIR, f"{tag}_stats.csv")
    step_csv_path = os.path.join(out_dir, f"episode_{tag}.csv")

    print(
        f"\n=== Episode [{tag}] | scenario={scenario} | policy={policy_name} | shield={use_shield} | {steps}x{step_sec}s ===",
        flush=True,
    )

    # Start benign traffic on saferl_benign1 (add 8s buffer for Locust startup)
    locust_proc = subprocess.Popen(
        [
            "docker", "exec", "saferl_benign1",
            "locust", "-f", "/app/locust/locustfile.py",
            "--headless", "--host", "http://10.10.2.10",
            "-u", "5", "-r", "2", "-t", f"{episode_duration + 6}s",
            "--csv", locust_prefix_cont,
            "--only-summary",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(6.0)
    gw.telemetry()  # Refresh baseline right before step 1

    attack_proc: Optional[subprocess.Popen] = None
    attack_cmd = build_attack_cmd(scenario, attack_duration_s)
    attack_started_at: Optional[float] = None
    first_mitigation_at: Optional[float] = None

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
        "attacker1_dports",
        "attacker1_syn_conns",
        "attacker1_http_conns",
        "health_ok",
        "health_latency_ms",
        "web_rps_10s",
        "proposed_action",
        "proposed_target",
        "proposed_ttl",
        "shield_verdict",
        "shield_reason",
        "shield_ms",
        "final_action",
        "final_target",
        "final_ttl",
        "enforce_ms",
        "active_rules_count",
        "reward",
    ]

    ep_t0 = time.monotonic()
    prev_step_end = ep_t0
    step_durations = []
    verdict_counts = {"ALLOW": 0, "DENY": 0, "SUBSTITUTE": 0, "ROLLBACK": 0, "BYPASS": 0}
    total_reward = 0.0

    with open(step_csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for step in range(1, steps + 1):
            # Trigger attack at attack_start_step
            if attack_cmd and step == attack_start_step and attack_proc is None:
                attack_started_at = time.monotonic()
                attack_proc = subprocess.Popen(
                    ["docker", "exec", "saferl_attacker1"] + attack_cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                print(f"  [step {step}] Started attack: {scenario} ({attack_duration_s}s)", flush=True)

            # Wait until the scheduled end of this 5s step window before reading telemetry & deciding
            target_deadline = ep_t0 + step * step_sec
            # Collect telemetry near the end of the 5s window (leave ~0.3s margin for enforce)
            wait_s = (target_deadline - 0.35) - time.monotonic()
            if wait_s > 0:
                time.sleep(wait_s)

            attack_active = (
                attack_proc is not None and attack_proc.poll() is None
            )

            tel = gw.telemetry()
            st = gw.state()
            active_rules = st.get("active_rules", {})

            proposal = policy.select_action(tel, active_rules)

            if shield is not None:
                dec: ShieldDecision = shield.evaluate(proposal, tel, active_rules)
                verdict = dec.verdict
                reason = dec.reason_code
                shield_ms = dec.decision_ms
                final_act = dec.final
            else:
                verdict = "BYPASS"
                reason = "NO_SHIELD"
                shield_ms = 0.0
                final_act = proposal

            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1

            # Execute enforcement
            if final_act.action == "rollback":
                enf_res = gw.rollback()
                enf_ms = float(enf_res.get("rollback_ms", 0.0))
            elif final_act.action == "no_op":
                enf_ms = 0.0
            else:
                enf_res = gw.enforce(
                    action=final_act.action,
                    target=final_act.target,
                    ttl=final_act.ttl,
                    rate=final_act.rate,
                )
                enf_ms = float(enf_res.get("enforce_ms", 0.0))
                if enf_res.get("ok") and first_mitigation_at is None and attack_started_at is not None:
                    first_mitigation_at = time.monotonic()

            reward = compute_reward(tel, final_act, verdict, attack_active)
            total_reward += reward

            # Sleep remaining tiny fraction to hit exact 5.0s step boundary
            rem = target_deadline - time.monotonic()
            if rem > 0:
                time.sleep(rem)

            step_now = time.monotonic()
            step_elapsed = round(step_now - prev_step_end, 3)
            prev_step_end = step_now
            step_durations.append(step_elapsed)

            att1 = tel.get("conntrack", {}).get("per_ip", {}).get("10.10.1.21", {})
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
                "attacker1_dports": att1.get("unique_dports", 0),
                "attacker1_syn_conns": att1.get("syn_conns", 0),
                "attacker1_http_conns": att1.get("http_conns", 0),
                "health_ok": web["health_ok"],
                "health_latency_ms": web["health_latency_ms"],
                "web_rps_10s": web["rps_10s"],
                "proposed_action": proposal.action,
                "proposed_target": proposal.target,
                "proposed_ttl": proposal.ttl,
                "shield_verdict": verdict,
                "shield_reason": reason,
                "shield_ms": shield_ms,
                "final_action": final_act.action,
                "final_target": final_act.target,
                "final_ttl": final_act.ttl,
                "enforce_ms": enf_ms,
                "active_rules_count": len(active_rules),
                "reward": reward,
            }
            writer.writerow(row)
            f.flush()
            print(
                f"  step={step:02d} dt={step_elapsed:.2f}s | pps={nft['total_pps']:6.1f} syn={nft['syn_pps']:5.1f} "
                f"dports={att1.get('unique_dports',0):3d} lat={web['health_latency_ms']:5.1f}ms | "
                f"prop={proposal.action}({proposal.target}) -> [{verdict}:{reason}] -> {final_act.action}({final_act.target}) | R={reward:+.2f}",
                flush=True,
            )

    # Cleanup
    if attack_proc is not None:
        try:
            attack_proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            attack_proc.kill()
    try:
        locust_proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        locust_proc.kill()

    gw.rollback()
    time.sleep(2.0)

    locust_summary = parse_locust_stats(locust_stats_host)
    ttd_s = (
        round(first_mitigation_at - attack_started_at, 2)
        if (first_mitigation_at is not None and attack_started_at is not None)
        else None
    )

    summary = {
        "tag": tag,
        "scenario": scenario,
        "policy": policy_name,
        "use_shield": use_shield,
        "steps": steps,
        "target_step_sec": step_sec,
        "avg_step_elapsed_s": round(sum(step_durations) / len(step_durations), 3),
        "min_step_elapsed_s": min(step_durations),
        "max_step_elapsed_s": max(step_durations),
        "total_reward": round(total_reward, 3),
        "time_to_mitigate_s": ttd_s,
        "shield_verdicts": verdict_counts,
        "locust": locust_summary,
        "step_csv": step_csv_path,
    }
    summary_path = os.path.join(out_dir, f"summary_{tag}.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"  => Summary [{tag}]: Locust={locust_summary} | TTM={ttd_s}s | Verdicts={verdict_counts}", flush=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="SafeRL-Shield Episode Lab Runner")
    parser.add_argument("--scenario", required=True, choices=["benign_only", "port_scan", "syn_flood", "http_flood"])
    parser.add_argument("--policy", required=True, choices=["no_defense", "static_rules", "ppo_mock"])
    parser.add_argument("--shield", action="store_true", help="Enable Runtime Action Shield")
    parser.add_argument("--steps", type=int, default=8)
    parser.add_argument("--step-sec", type=float, default=5.0)
    parser.add_argument("--attack-start-step", type=int, default=2)
    parser.add_argument("--attack-duration", type=int, default=25)
    parser.add_argument("--tag", default="")
    args = parser.parse_args()

    run_episode(
        scenario=args.scenario,
        policy_name=args.policy,
        use_shield=args.shield,
        steps=args.steps,
        step_sec=args.step_sec,
        attack_start_step=args.attack_start_step,
        attack_duration_s=args.attack_duration,
        run_tag=args.tag,
    )


if __name__ == "__main__":
    main()
