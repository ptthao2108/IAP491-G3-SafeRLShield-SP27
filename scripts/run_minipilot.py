"""Run the full Day-1 Mini-Pilot across all 3 attack scenarios:
- port_scan
- syn_flood
- http_flood

Policies evaluated:
1. static_rules (no shield)
2. ppo_mock (no shield) - demonstrates unsafe /24 subnet blocking impact on benign traffic
3. ppo_mock + shield    - demonstrates ALLOW/DENY/SUBSTITUTE/ROLLBACK protection

Saves all per-step CSVs, per-episode summary JSONs, and an aggregated `minipilot_results.json`.
"""

import json
import os
import time

from lab.runner import DEFAULT_OUT_DIR, run_episode

SCENARIOS = ["port_scan", "syn_flood", "http_flood"]


def main() -> None:
    os.makedirs(DEFAULT_OUT_DIR, exist_ok=True)
    results = []

    plan = [
        # (scenario, policy_name, use_shield, tag)
        ("port_scan", "static_rules", False, "port_scan_static"),
        ("syn_flood", "static_rules", False, "syn_flood_static"),
        ("http_flood", "static_rules", False, "http_flood_static"),
        ("port_scan", "ppo_mock", False, "port_scan_ppo_unshielded"),
        ("syn_flood", "ppo_mock", False, "syn_flood_ppo_unshielded"),
        ("http_flood", "ppo_mock", False, "http_flood_ppo_unshielded"),
        ("port_scan", "ppo_mock", True, "port_scan_ppo_shield"),
        ("syn_flood", "ppo_mock", True, "syn_flood_ppo_shield"),
        ("http_flood", "ppo_mock", True, "http_flood_ppo_shield"),
    ]

    for scenario, policy_name, use_shield, tag in plan:
        res = run_episode(
            scenario=scenario,
            policy_name=policy_name,
            use_shield=use_shield,
            steps=8,
            step_sec=5.0,
            attack_start_step=2,
            attack_duration_s=25,
            out_dir=DEFAULT_OUT_DIR,
            run_tag=tag,
            controller_mode="container",  # cùng đường với CLI; "local" chỉ để đối chiếu
        )
        results.append(res)
        # Brief cooldown between episodes for conntrack/web recovery
        time.sleep(3.0)

    out_path = os.path.join(DEFAULT_OUT_DIR, "minipilot_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\n=== Mini-Pilot complete! Saved aggregated results to {out_path} ===", flush=True)


if __name__ == "__main__":
    main()
