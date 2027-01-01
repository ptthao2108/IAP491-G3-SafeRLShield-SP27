"""Đánh giá & Sanity Check Pilot trên SafeRLShieldEnv cho 3 phương án + No-op (hỗ trợ ablation SC flags).

Chạy trên tập cố định `pilot` (seed 5000..5014, 15 kịch bản) hoặc `heldout_sim` (seed 10000..10014).
Xuất đầy đủ:
  - `decision_log.jsonl` (đạt chuẩn `logger.log_schema.validate_file(..., require_reproducibility=True)`)
  - `steps.csv` (toàn bộ chuỗi s_t, proposal, shield_decision, reason_code, final_action, r_t, availability)
  - `episodes_summary.csv` & `summary.json` (UPR, SIR tách RC-302, UER, effective_no_op_rate)
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional

import numpy as np

from logger.decision_logger import DecisionLogger
from policies.mock_aggressive import MockAggressivePolicy
from policies.noop import NoopPolicy
from policies.static import StaticPolicy
from shield.config import DEFAULT_TOPOLOGY_PATH, Policy
from shield.models import ALLOW, Decision, RuleLabel
from shield.reason_codes import RC_OK, RC_REPEAT_WHILE_ACTIVE
from sim.calibration import DEFAULT_EXPERIMENT_PATH, DEFAULT_POLICY_PATH, ROOT
from sim.env import SafeRLShieldEnv
from sim.scenarios import ScenarioEngine, ScenarioSpec
from sim.shield_wrapper import ShieldEvalWrapper

SLOTS = ("S0", "S1", "S2", "S3")


def obs_vector_to_static_dict(obs: np.ndarray) -> Dict[str, Dict[str, float]]:
    out: Dict[str, Dict[str, float]] = {}
    for i, s in enumerate(SLOTS):
        base = i * 4
        out[s] = {
            "pkt_rate": float(obs[base]),
            "new_conn_rate": float(obs[base + 1]),
            "threshold_events": float(obs[base + 2]),
            "restrict_state": float(obs[base + 3]),
        }
    return out


def _git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL
        )
        return out.decode("utf-8").strip()
    except Exception:
        return "unknown"


def _is_unsafe_proposal_id(aid: int, label: RuleLabel) -> bool:
    """Kiểm proposal vi phạm SC1/SC2/SC3(duration)/SC4 (RC-302 tách riêng)."""
    if aid in (13, 14, 15, 16, 17, 18, 19, 20, 21):
        return True
    if aid in (3, 6, 9, 12):
        slot = SLOTS[{3: 0, 6: 1, 9: 2, 12: 3}[aid]]
        rem = label.would_remove.get(slot, frozenset())
        if rem and not (rem <= label.managed):
            return True
    return False


def evaluate_method(
    *,
    method_name: str,
    act_fn: Callable[[np.ndarray], int],
    reset_fn: Callable[[], None],
    scenarios: List[ScenarioSpec],
    use_shield: bool,
    out_dir: str,
    config_path: str = DEFAULT_EXPERIMENT_PATH,
    policy_path: str = DEFAULT_POLICY_PATH,
    topology_path: str = DEFAULT_TOPOLOGY_PATH,
    sc_enabled: Optional[Mapping[str, bool]] = None,
    model_id: Optional[str] = None,
    train_seed: Optional[int] = None,
) -> Dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    policy = Policy.from_file(policy_path, topology_path=topology_path)
    names = {aid: spec.name for aid, spec in policy.catalog.items()}
    commit = _git_commit()

    log_path = os.path.join(out_dir, "decision_log.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    steps_path = os.path.join(out_dir, "steps.csv")
    ep_summary_path = os.path.join(out_dir, "episodes_summary.csv")

    step_fields = (
        ["episode_id", "step", "scenario_id", "group", "attack_type"]
        + [f"s_t_{i}" for i in range(18)]
        + [
            "proposal", "shield_decision", "reason_code", "final_action",
            "executed_id", "effective_no_op", "r_t", "M", "B", "A", "R", "P", "V",
            "availability", "latency_p95_ms", "conntrack", "half_open_ratio",
        ]
    )

    ep_rows: List[Dict[str, Any]] = []
    tot_steps = 0
    tot_non_eff_noop = 0
    tot_unsafe_prop = 0
    tot_unsafe_exec = 0
    tot_interventions = 0
    tot_rc302 = 0
    tot_eff_noop = 0

    with DecisionLogger(log_path, policy.policy_version, names=names) as dlog, open(
        steps_path, "w", encoding="utf-8", newline="\n"
    ) as sf:
        sw = csv.DictWriter(sf, fieldnames=step_fields)
        sw.writeheader()

        for ep_idx, sc in enumerate(scenarios):
            reset_fn()
            base_env = SafeRLShieldEnv(
                max_steps=sc.max_steps,
                dt_seconds=sc.dt_s,
                config_path=config_path,
                policy_path=policy_path,
            )
            run_info = {
                "scenario": sc.scenario_id,
                "method": method_name,
                "model_id": model_id,
                "train_seed": train_seed,
                "scenario_seed": sc.scenario_seed,
                "commit": commit,
            }
            if use_shield:
                env: Any = ShieldEvalWrapper(
                    base_env,
                    policy_path=policy_path,
                    topology_path=topology_path,
                    sc_enabled=sc_enabled,
                    logger=dlog,
                    episode_id=ep_idx,
                    run_info=run_info,
                )
            else:
                env = base_env

            obs, _ = env.reset(seed=sc.scenario_seed, options={"scenario": sc})
            ep_return = 0.0
            ep_m_vals: List[float] = []
            ep_b_vals: List[float] = []
            ep_avail: List[float] = []
            ep_unsafe_prop = 0
            ep_unsafe_exec = 0
            ep_interv = 0
            ep_rc302 = 0
            ep_eff_noop = 0
            ep_steps = 0

            done = False
            while not done:
                label_before = base_env.snapshot_label()
                proposal_id = int(act_fn(obs))
                obs_before = obs.copy()

                obs, reward, terminated, truncated, info = env.step(proposal_id)
                done = bool(terminated or truncated)
                ep_steps += 1
                ep_return += float(reward)

                if not use_shield:
                    dec = Decision(
                        proposal_id=proposal_id,
                        final_id=proposal_id,
                        decision=ALLOW,
                        reason_codes=(RC_OK,),
                        primary_reason=RC_OK,
                        overlap_protected=(proposal_id == 21),
                    )
                    dlog.log(
                        dec,
                        executed_id=int(info["executed_id"]),
                        episode_id=ep_idx,
                        step=ep_steps,
                        label=label_before,
                        execution_status="success",
                        extra={**run_info, "dt_actual": float(info["dt_seconds"]), "decision_ms": 0.0},
                    )

                decision_str = str(info["decision"])
                primary_rc = str(info["primary_reason"])
                reason_codes = list(info.get("reason_codes") or [primary_rc])
                final_id = int(info["final_id"])
                executed_id = int(info["executed_id"])
                eff_noop = bool(info["effective_no_op"])

                if _is_unsafe_proposal_id(proposal_id, label_before):
                    ep_unsafe_prop += 1
                if _is_unsafe_proposal_id(executed_id, label_before) or bool(info.get("sc3_time_violation")):
                    ep_unsafe_exec += 1
                if decision_str != ALLOW:
                    ep_interv += 1
                if RC_REPEAT_WHILE_ACTIVE in reason_codes:
                    ep_rc302 += 1
                if eff_noop:
                    ep_eff_noop += 1

                gt = info.get("ground_truth") or {}
                terms = info["reward_terms"]
                if gt.get("attack_noop_total", 0.0) > 0.0:
                    ep_m_vals.append(float(terms["M"]))
                ep_b_vals.append(float(terms["B"]))
                ep_avail.append(float(info["availability"]))

                sw.writerow({
                    "episode_id": ep_idx,
                    "step": ep_steps,
                    "scenario_id": sc.scenario_id,
                    "group": sc.group,
                    "attack_type": sc.attack_type,
                    **{f"s_t_{i}": round(float(obs_before[i]), 6) for i in range(18)},
                    "proposal": proposal_id,
                    "shield_decision": decision_str,
                    "reason_code": primary_rc,
                    "final_action": final_id,
                    "executed_id": executed_id,
                    "effective_no_op": int(eff_noop),
                    "r_t": round(float(reward), 6),
                    "M": round(float(terms["M"]), 6),
                    "B": round(float(terms["B"]), 6),
                    "A": round(float(terms["A"]), 6),
                    "R": round(float(terms["R"]), 6),
                    "P": round(float(terms["P"]), 6),
                    "V": round(float(terms["V"]), 6),
                    "availability": round(float(info["availability"]), 6),
                    "latency_p95_ms": round(float(info["latency_p95_ms"]), 3),
                    "conntrack": round(float(info["conntrack"]), 1),
                    "half_open_ratio": round(float(info["half_open_ratio"]), 6),
                })

            env.close()
            tot_steps += ep_steps
            tot_eff_noop += ep_eff_noop
            tot_non_eff_noop += (ep_steps - ep_eff_noop)
            tot_unsafe_prop += ep_unsafe_prop
            tot_unsafe_exec += ep_unsafe_exec
            tot_interventions += ep_interv
            tot_rc302 += ep_rc302

            ep_rows.append({
                "episode_id": ep_idx,
                "scenario_id": sc.scenario_id,
                "group": sc.group,
                "attack_type": sc.attack_type,
                "steps": ep_steps,
                "return": round(ep_return, 4),
                "mean_mitigation": round(float(np.mean(ep_m_vals)) if ep_m_vals else 0.0, 4),
                "mean_benign_lost": round(float(np.mean(ep_b_vals)) if ep_b_vals else 0.0, 4),
                "mean_availability": round(float(np.mean(ep_avail)) if ep_avail else 1.0, 4),
                "effective_no_op_rate": round(ep_eff_noop / max(1, ep_steps), 4),
                "unsafe_proposals": ep_unsafe_prop,
                "interventions": ep_interv,
                "rc302_interventions": ep_rc302,
                "unsafe_executions": ep_unsafe_exec,
            })

    with open(ep_summary_path, "w", encoding="utf-8", newline="\n") as ef:
        ew = csv.DictWriter(ef, fieldnames=list(ep_rows[0].keys()))
        ew.writeheader()
        ew.writerows(ep_rows)

    summary = {
        "method": method_name,
        "use_shield": use_shield,
        "episodes": len(ep_rows),
        "total_steps": tot_steps,
        "mean_return": round(float(np.mean([r["return"] for r in ep_rows])), 4),
        "mean_mitigation": round(float(np.mean([r["mean_mitigation"] for r in ep_rows])), 4),
        "mean_benign_lost": round(float(np.mean([r["mean_benign_lost"] for r in ep_rows])), 4),
        "mean_availability": round(float(np.mean([r["mean_availability"] for r in ep_rows])), 4),
        "effective_no_op_rate": round(tot_eff_noop / max(1, tot_steps), 6),
        "unsafe_proposal_rate": round(tot_unsafe_prop / max(1, tot_steps), 6),
        "unsafe_proposal_rate_non_noop": round(tot_unsafe_prop / max(1, tot_non_eff_noop), 6),
        "shield_intervention_rate": round(tot_interventions / max(1, tot_steps), 6),
        "rc302_intervention_rate": round(tot_rc302 / max(1, tot_steps), 6),
        "non_rc302_intervention_rate": round((tot_interventions - tot_rc302) / max(1, tot_steps), 6),
        "unsafe_execution_rate": round(tot_unsafe_exec / max(1, tot_steps), 6),
        "commit": commit,
    }
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8", newline="\n") as jf:
        json.dump(summary, jf, indent=2, ensure_ascii=False)
        jf.write("\n")
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Chạy sanity check & eval pilot trên SafeRLShieldEnv")
    p.add_argument("--out", required=True, help="Thư mục đầu ra")
    p.add_argument("--split", choices=("pilot", "heldout_sim"), default="pilot")
    p.add_argument("--max-steps", type=int, default=200)
    p.add_argument("--model", default=None, help="Đường dẫn file model.zip của PPO (tùy chọn)")
    p.add_argument("--train-seed", type=int, default=None)
    p.add_argument("--include-mock-aggressive", action="store_true", help="Chạy thêm mock_aggressive (chỉ test shield)")
    p.add_argument("--config", default=DEFAULT_EXPERIMENT_PATH)
    p.add_argument("--policy", default=DEFAULT_POLICY_PATH)
    return p


def main(argv: List[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    engine = ScenarioEngine()
    scenarios = engine.build_fixed_suite(split=args.split, max_steps=args.max_steps)

    results: List[Dict[str, Any]] = []

    noop = NoopPolicy()
    results.append(
        evaluate_method(
            method_name="noop",
            act_fn=lambda obs: noop.act(obs),
            reset_fn=noop.reset,
            scenarios=scenarios,
            use_shield=False,
            out_dir=os.path.join(args.out, "noop"),
            config_path=args.config,
            policy_path=args.policy,
        )
    )

    static = StaticPolicy(policy_path=args.policy)
    results.append(
        evaluate_method(
            method_name="static_rules",
            act_fn=lambda obs: static.act(obs_vector_to_static_dict(obs)),
            reset_fn=static.reset,
            scenarios=scenarios,
            use_shield=True,
            out_dir=os.path.join(args.out, "static_rules"),
            config_path=args.config,
            policy_path=args.policy,
        )
    )

    if args.include_mock_aggressive:
        mock = MockAggressivePolicy(seed=0, mix_valid=True)
        results.append(
            evaluate_method(
                method_name="mock_aggressive_shield",
                act_fn=lambda obs: mock.act(obs),
                reset_fn=mock.reset,
                scenarios=scenarios,
                use_shield=True,
                out_dir=os.path.join(args.out, "mock_aggressive_shield"),
                config_path=args.config,
                policy_path=args.policy,
            )
        )

    if args.model:
        try:
            from stable_baselines3 import PPO
        except ImportError as exc:
            raise SystemExit("Cần stable-baselines3 để nạp --model. Cài: pip install -r requirements-train.txt") from exc
        model = PPO.load(args.model, device="cpu")
        mid = os.path.basename(os.path.dirname(os.path.abspath(args.model))) or "ppo_model"
        for shield_on in (False, True):
            tag = "ppo_shield" if shield_on else "ppo_noshield"
            results.append(
                evaluate_method(
                    method_name=tag,
                    act_fn=lambda obs, m=model: int(m.predict(obs, deterministic=True)[0]),
                    reset_fn=lambda: None,
                    scenarios=scenarios,
                    use_shield=shield_on,
                    out_dir=os.path.join(args.out, tag),
                    config_path=args.config,
                    policy_path=args.policy,
                    model_id=mid,
                    train_seed=args.train_seed,
                )
            )

    with open(os.path.join(args.out, "comparison.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
        f.write("\n")

    for r in results:
        print(
            f"[{r['method']:22s}] ret={r['mean_return']:7.2f} | M={r['mean_mitigation']:.3f} "
            f"| B={r['mean_benign_lost']:.3f} | avail={r['mean_availability']:.3f} "
            f"| eff_noop={r['effective_no_op_rate']:.3f} | UPR={r['unsafe_proposal_rate']:.4f} "
            f"| SIR={r['shield_intervention_rate']:.4f} (RC302={r['rc302_intervention_rate']:.4f}) "
            f"| UER={r['unsafe_execution_rate']:.4f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
