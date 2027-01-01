"""Tiện ích MLOps cho SafeRL-Shield: đọc cấu hình train, cố định seed, snapshot YAML và load model/env.

Đặt trực tiếp trong `sim/` (không tạo package gốc mới).
"""
from __future__ import annotations

import copy
import hashlib
import os
import random
import subprocess
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

import numpy as np
import yaml

from .calibration import DEFAULT_EXPERIMENT_PATH, DEFAULT_POLICY_PATH, ROOT
from .scenarios import ScenarioEngine, ScenarioSpec

DEFAULT_TRAINING_CONFIG: Dict[str, Any] = {
    "run_dir": "models",
    "run_name": "ppo_sim",
    "tb_log_dir": None,
    "seed": 0,
    "total_timesteps": 200_000,
    "use_vec_normalize": False,
    "eval": {
        "split": "pilot",
        "eval_freq": 10_000,
        "n_eval_episodes": 15,
        "deterministic": True,
    },
    "early_stopping": {
        "enabled": False,
        "max_no_improvement_evals": 5,
        "min_evals": 3,
    },
    "ppo": {
        "learning_rate": 3e-4,
        "n_steps": 2048,
        "batch_size": 64,
        "n_epochs": 10,
        "gamma": 0.99,
        "gae_lambda": 0.95,
        "ent_coef": 0.01,
    },
    "smoke_test": {
        "total_timesteps": 4000,
        "eval_freq": 2000,
        "n_eval_episodes": 3,
        "n_steps": 512,
        "batch_size": 64,
    },
}


def _deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(dict(base))
    for k, v in override.items():
        if isinstance(v, Mapping) and isinstance(out.get(k), Mapping):
            out[k] = _deep_merge(out[k], v)
        elif v is not None:
            out[k] = copy.deepcopy(v)
        elif k not in out:
            out[k] = None
    return out


def load_training_config(experiment_path: Optional[str] = None) -> Dict[str, Any]:
    """Đọc khối `training:` từ `config/experiment.yaml`, gộp với giá trị mặc định."""
    path = DEFAULT_EXPERIMENT_PATH if experiment_path is None else str(experiment_path)
    if not os.path.exists(path):
        return copy.deepcopy(DEFAULT_TRAINING_CONFIG)
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return _deep_merge(DEFAULT_TRAINING_CONFIG, data.get("training") or {})


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL
        )
        return out.decode("utf-8").strip()
    except Exception:
        return "unknown"


def set_global_seeds(seed: int) -> None:
    """Cố định seed đồng bộ cho random, numpy và torch (CPU-only ổn định)."""
    s = int(seed)
    random.seed(s)
    np.random.seed(s)
    try:
        import torch

        torch.set_num_threads(1)
        torch.manual_seed(s)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(s)
    except ImportError:
        pass


def save_config_snapshot(
    out_dir: str,
    *,
    experiment_path: str = DEFAULT_EXPERIMENT_PATH,
    policy_path: str = DEFAULT_POLICY_PATH,
    resolved_training: Mapping[str, Any],
    extra: Optional[Mapping[str, Any]] = None,
) -> str:
    """Lưu `config_snapshot.yaml` gồm bản sao `experiment.yaml`, `policy.yaml` và cấu hình đã phân giải."""
    os.makedirs(out_dir, exist_ok=True)
    with open(experiment_path, "r", encoding="utf-8") as f:
        exp_data = yaml.safe_load(f) or {}
    with open(policy_path, "r", encoding="utf-8") as f:
        pol_data = yaml.safe_load(f) or {}

    snapshot: Dict[str, Any] = {
        "commit": git_commit(),
        "hashes": {
            "experiment_yaml": sha256_file(experiment_path),
            "policy_yaml": sha256_file(policy_path),
        },
        "resolved_training": copy.deepcopy(dict(resolved_training)),
        "experiment_yaml": exp_data,
        "policy_yaml": pol_data,
    }
    if extra:
        snapshot["extra"] = copy.deepcopy(dict(extra))

    out_path = os.path.join(out_dir, "config_snapshot.yaml")
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        yaml.safe_dump(snapshot, f, sort_keys=False, allow_unicode=True)
    return out_path


def make_fixed_eval_env(
    *,
    split: str = "pilot",
    config_path: str = DEFAULT_EXPERIMENT_PATH,
    policy_path: str = DEFAULT_POLICY_PATH,
    reward_weights: Optional[Mapping[str, float]] = None,
    max_steps: Optional[int] = None,
):
    """Tạo Gymnasium Env đánh giá lặp vòng cố định qua tập kịch bản `split` (mặc định 15 kịch bản pilot)."""
    import gymnasium as gym
    from .env import SafeRLShieldEnv

    base = SafeRLShieldEnv(
        max_steps=max_steps,
        config_path=config_path,
        policy_path=policy_path,
        reward_weights=reward_weights,
    )
    scenarios: Sequence[ScenarioSpec] = ScenarioEngine(base.calibration).build_fixed_suite(
        split=split, max_steps=base.max_steps
    )

    class FixedSuiteEvalEnv(gym.Wrapper):
        def __init__(self, env: gym.Env, suite: Sequence[ScenarioSpec]):
            super().__init__(env)
            self._suite = list(suite)
            self._idx = 0

        def reset(self, *, seed: Optional[int] = None, options: Optional[Mapping[str, Any]] = None):
            sc = self._suite[self._idx % len(self._suite)]
            self._idx += 1
            opts = dict(options or {})
            opts.setdefault("scenario", sc)
            return self.env.reset(seed=sc.scenario_seed, options=opts)

    return FixedSuiteEvalEnv(base, scenarios)


def load_model_and_env(
    run_dir: str,
    *,
    model_filename: str = "best_model.zip",
    vec_norm_filename: Optional[str] = None,
    env_fn: Optional[Callable[[], Any]] = None,
    config_path: Optional[str] = None,
    policy_path: Optional[str] = None,
    device: str = "cpu",
):
    """Load model PPO và VecEnv (tự động nạp `vec_normalize.pkl` với `training=False`, `norm_reward=False`).

    Đảm bảo đánh giá/inference khớp tuyệt đối thang đo với lúc lưu `best_model.zip`.
    """
    from stable_baselines3 import PPO
    from stable_baselines3.common.vec_env import DummyVecEnv, VecNormalize
    from .env import SafeRLShieldEnv

    model_path = os.path.join(run_dir, model_filename)
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"Không tìm thấy model: {model_path}")

    if env_fn is None:
        cfg = config_path or DEFAULT_EXPERIMENT_PATH
        pol = policy_path or DEFAULT_POLICY_PATH
        env_fn = lambda: SafeRLShieldEnv(config_path=cfg, policy_path=pol)

    vec_env: Any = DummyVecEnv([env_fn])

    # Xác định file VecNormalize đồng bộ tương ứng với model
    if vec_norm_filename is None:
        if model_filename == "final_model.zip" and os.path.isfile(os.path.join(run_dir, "vec_normalize_final.pkl")):
            vec_norm_filename = "vec_normalize_final.pkl"
        else:
            vec_norm_filename = "vec_normalize.pkl"

    vec_path = os.path.join(run_dir, vec_norm_filename)
    if os.path.isfile(vec_path):
        vec_env = VecNormalize.load(vec_path, vec_env)
        vec_env.training = False
        vec_env.norm_reward = False

    model = PPO.load(model_path, env=vec_env, device=device)
    return model, vec_env
