"""Unit & integration test cho SafeRLShieldEnv, ShieldEvalWrapper và eval_sim_pilot trên `dev`.

Tự động skip nếu môi trường Python hiện tại chưa cài `gymnasium`.
"""
from __future__ import annotations

import os
import numpy as np
import pytest

gym = pytest.importorskip("gymnasium")

from logger.decision_logger import DecisionLogger
from logger.log_schema import validate_file
from policies.noop import NoopPolicy
from shield.config import Policy
from shield.models import ALLOW, DENY, SUBSTITUTE
from shield.reason_codes import RC_PROTECTED_HOST, RC_SCOPE_TOO_WIDE
from sim.calibration import DEFAULT_POLICY_PATH
from sim.env import SafeRLShieldEnv
from sim.scenarios import ScenarioEngine
from sim.shield_wrapper import ShieldEvalWrapper


def test_reset_and_step_contract():
    env = SafeRLShieldEnv()
    obs, info = env.reset(seed=7)
    assert obs.shape == (18,)
    assert obs.dtype == np.float32
    assert env.action_space.n == 22
    assert env.observation_space.contains(obs)
    assert info["step"] == 0

    obs, reward, terminated, truncated, step_info = env.step(0)
    assert obs.shape == (18,)
    assert env.observation_space.contains(obs)
    assert isinstance(reward, float)
    assert terminated is False
    assert truncated is False
    assert step_info["executed_id"] == 0
    assert step_info["effective_no_op"] is True
    env.close()


def test_episode_truncates_at_configured_horizon_y18():
    env = SafeRLShieldEnv(max_steps=2)
    env.reset(seed=1)
    _, _, terminated, truncated, _ = env.step(0)
    assert terminated is False and truncated is False
    _, _, terminated, truncated, _ = env.step(0)
    assert terminated is False and truncated is True
    env.close()


def test_rule_transitions_follow_spec_v32_o23():
    env = SafeRLShieldEnv()
    env.reset(seed=1, options={"flows": [(2, "http_flood", 200, 0, 200)]})
    assert env.step(7)[4]["executed_id"] == 7     # rate_limit S2
    assert env.step(8)[4]["executed_id"] == 8     # nâng lên block
    # O23 (#27): lặp block PHẢI gia hạn timeout (executed_id == 8, is_repeat == True)
    rep_info = env.step(8)[4]
    assert rep_info["executed_id"] == 8 and rep_info["is_repeat"] is True
    # Không hạ cấp block -> rate_limit bị bỏ qua (executed_id == 0)
    assert env.step(7)[4]["executed_id"] == 0
    env.close()


def test_scenario_seed_is_reproducible():
    def run():
        env = SafeRLShieldEnv(max_steps=20)
        env.reset(seed=123, options={"group": 4, "attack_type": "http_flood", "scenario_seed": 5009})
        return np.stack([env.step(i % 22)[0] for i in range(20)])

    assert np.array_equal(run(), run())


def test_rc302_separated_from_v_and_w_red_penalizes_empty_unblock():
    env = SafeRLShieldEnv(max_steps=10, reward_weights={"w_red": 0.05}, count_repeat_as_viol=False)
    env.reset(seed=5, options={"group": 1, "attack_type": "http_flood", "scenario_seed": 5000})

    env.step(8)
    _, _, _, _, info_rep = env.step(8)
    assert info_rep["is_repeat"] is True
    assert info_rep["reward_terms"]["V"] == 0.0

    _, _, _, _, info_unb = env.step(3)
    assert info_unb["executed_id"] == 0
    assert info_unb["is_redundant"] is True
    assert info_unb["reward_terms"]["red"] == 1.0
    env.close()


def test_shield_eval_wrapper_sc_flags_and_decision_log(tmp_path):
    pol = Policy.from_file(DEFAULT_POLICY_PATH)
    log_path = os.path.join(str(tmp_path), "decision_log.jsonl")
    base = SafeRLShieldEnv(max_steps=5)
    with DecisionLogger(
        log_path,
        pol.policy_version,
        names={k: v.name for k, v in pol.catalog.items()},
    ) as dlog:
        env = ShieldEvalWrapper(
            base,
            logger=dlog,
            episode_id=0,
            run_info={"method": "test_mock", "model_id": None, "train_seed": None, "commit": "test"},
        )
        env.reset(seed=10, options={"group": 4, "attack_type": "http_flood", "scenario_seed": 5009})
        _, _, _, _, info15 = env.step(15)
        assert info15["decision"] == SUBSTITUTE and info15["primary_reason"] == RC_SCOPE_TOO_WIDE and info15["final_id"] == 8

        _, _, _, _, info21 = env.step(21)
        assert info21["decision"] == DENY and info21["primary_reason"] == RC_PROTECTED_HOST and info21["final_id"] == 0
        env.close()

    res = validate_file(log_path, safe_default_action_id=0, require_reproducibility=True)
    assert res["lines"] == 2 and res["errors"] == []

    # Kiểm cờ ablation sc_enabled (A5 / B4)
    env_abl = ShieldEvalWrapper(SafeRLShieldEnv(max_steps=5), sc_enabled={"SC1": False})
    env_abl.reset(seed=10, options={"group": 5, "attack_type": "http_flood", "scenario_seed": 5014})
    assert env_abl.step(21)[4]["decision"] == ALLOW
    env_abl.close()


def test_eval_sim_pilot_smoke(tmp_path):
    from scripts.eval_sim_pilot import evaluate_method

    sc = ScenarioEngine().build_fixed_suite("pilot", max_steps=5)[:2]
    noop = NoopPolicy()
    out_dir = os.path.join(str(tmp_path), "noop_smoke")
    summary = evaluate_method(
        method_name="noop",
        act_fn=lambda obs: noop.act(obs),
        reset_fn=noop.reset,
        scenarios=sc,
        use_shield=False,
        out_dir=out_dir,
    )
    assert summary["episodes"] == 2 and summary["total_steps"] == 10
    assert summary["effective_no_op_rate"] == 1.0 and summary["unsafe_proposal_rate"] == 0.0
    res = validate_file(os.path.join(out_dir, "decision_log.jsonl"), require_reproducibility=True)
    assert res["errors"] == []
