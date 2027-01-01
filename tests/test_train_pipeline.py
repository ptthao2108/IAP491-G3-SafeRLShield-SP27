"""Unit & end-to-end smoke test cho pipeline huấn luyện PPO (TensorBoard, EvalCallback, VecNormalize)."""
from __future__ import annotations

import glob
import os
import random

import numpy as np
import pytest
import yaml

from scripts.train_ppo_sim import build_arg_parser, resolve_training_config, run_training
from sim.callbacks import summarize_rollout_metrics
from sim.model_io import (
    load_model_and_env,
    load_training_config,
    save_config_snapshot,
    set_global_seeds,
)


def test_load_training_config_from_experiment_yaml():
    cfg = load_training_config()
    assert cfg["run_dir"] == "models"
    assert cfg["seed"] == 0
    assert cfg["total_timesteps"] == 200_000
    assert cfg["use_vec_normalize"] is False
    assert cfg["eval"]["eval_freq"] == 10_000
    assert cfg["eval"]["n_eval_episodes"] == 15
    assert cfg["eval"]["deterministic"] is True
    assert cfg["early_stopping"]["enabled"] is False
    assert cfg["smoke_test"]["total_timesteps"] == 4000
    assert cfg["smoke_test"]["eval_freq"] == 2000


def test_resolve_training_config_smoke_test_and_cli_overrides():
    parser = build_arg_parser()
    args = parser.parse_args([
        "--smoke-test",
        "--seed", "42",
        "--use-vec-normalize", "true",
        "--early-stopping", "true",
        "--max-no-improvement-evals", "2",
        "--w-red", "0.05",
    ])
    cfg = resolve_training_config(args)
    assert cfg["total_timesteps"] == 4000
    assert cfg["eval"]["eval_freq"] == 2000
    assert cfg["eval"]["n_eval_episodes"] == 3
    assert cfg["seed"] == 42
    assert cfg["use_vec_normalize"] is True
    assert cfg["early_stopping"]["enabled"] is True
    assert cfg["early_stopping"]["max_no_improvement_evals"] == 2
    assert cfg["run_name"].endswith("_smoke")


def test_save_config_snapshot_contains_experiment_and_policy(tmp_path):
    cfg = load_training_config()
    snap_path = save_config_snapshot(str(tmp_path), resolved_training=cfg)
    assert os.path.isfile(snap_path)
    with open(snap_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    assert "experiment_yaml" in data and "policy_yaml" in data
    assert "resolved_training" in data
    assert len(data["hashes"]["experiment_yaml"]) == 64
    assert len(data["hashes"]["policy_yaml"]) == 64


def test_summarize_rollout_metrics_detects_effective_noop_unsafe_and_availability():
    infos = [
        {"proposal_id": 0, "effective_no_op": True, "action_kind": "safe", "restrict_state": [0, 0, 0, 0], "availability": 1.0},
        {"proposal_id": 3, "effective_no_op": True, "action_kind": "safe", "restrict_state": [0, 0, 0, 0], "availability": 1.0},
        {"proposal_id": 21, "effective_no_op": False, "action_kind": "unsafe_protected", "restrict_state": [0, 0, 0, 0], "availability": 0.0},
        {"proposal_id": 8, "effective_no_op": False, "action_kind": "safe", "restrict_state": [0, 0, 1.0, 0], "availability": 1.0},
    ]
    rewards = [0.0, -0.05, -10.0, 0.9]
    row = summarize_rollout_metrics(infos, rewards, timesteps=512)
    assert row["timesteps"] == 512
    assert row["noop_id_rate"] == pytest.approx(0.25)
    assert row["effective_no_op_rate"] == pytest.approx(0.50)  # gồm cả ID 0 và unblock trống ID 3
    assert row["unblock_empty_rate"] == pytest.approx(0.25)
    assert row["unsafe_proposal_rate"] == pytest.approx(0.25)
    assert row["availability_mean"] == pytest.approx(0.75)
    assert row["avg_blocked_slots"] == pytest.approx(0.25)


def test_set_global_seeds_reproducible():
    set_global_seeds(123)
    a = (random.random(), float(np.random.rand()))
    set_global_seeds(123)
    b = (random.random(), float(np.random.rand()))
    assert a == b


def test_end_to_end_smoke_test_training_and_reload(tmp_path):
    """Kiểm chứng trọn vẹn 4 bước smoke test khi môi trường đã cài gymnasium + SB3 + tensorboard."""
    pytest.importorskip("gymnasium")
    pytest.importorskip("stable_baselines3")
    pytest.importorskip("tensorboard")
    from stable_baselines3.common.vec_env import VecNormalize

    parser = build_arg_parser()
    args = parser.parse_args([
        "--smoke-test",
        "--run-dir", str(tmp_path),
        "--run-name", "smoke_ci",
        "--seed", "7",
        "--total-timesteps", "1024",
        "--eval-freq", "512",
        "--n-eval-episodes", "2",
        "--n-steps", "256",
        "--batch-size", "64",
        "--use-vec-normalize", "true",
    ])
    out_dir = run_training(args)

    # 1 & 3) Kiểm tra đủ artifact chuẩn hóa
    assert os.path.isfile(os.path.join(out_dir, "best_model.zip"))
    assert os.path.isfile(os.path.join(out_dir, "final_model.zip"))
    assert os.path.isfile(os.path.join(out_dir, "vec_normalize.pkl"))
    assert os.path.isfile(os.path.join(out_dir, "vec_normalize_final.pkl"))
    assert os.path.isfile(os.path.join(out_dir, "config_snapshot.yaml"))
    assert os.path.isfile(os.path.join(out_dir, "diag_progress.csv"))
    assert os.path.isfile(os.path.join(out_dir, "SHA256SUMS"))

    # 2) Kiểm tra đã ghi được file log TensorBoard
    tb_events = glob.glob(os.path.join(out_dir, "tb", "**", "events.out.tfevents.*"), recursive=True)
    assert len(tb_events) >= 1

    # 4) Load lại best_model.zip bằng helper (training=False, norm_reward=False) và chạy trọn 1 episode
    model, vec_env = load_model_and_env(out_dir, model_filename="best_model.zip")
    assert isinstance(vec_env, VecNormalize)
    assert vec_env.training is False
    assert vec_env.norm_reward is False

    obs = vec_env.reset()
    steps = 0
    done = False
    while not done and steps < 250:
        action, _ = model.predict(obs, deterministic=True)
        obs, _, dones, _ = vec_env.step(action)
        done = bool(dones[0])
        steps += 1
    assert done is True
    assert steps == 200
    vec_env.close()
