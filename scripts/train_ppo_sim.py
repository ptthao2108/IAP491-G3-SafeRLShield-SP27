"""Huấn luyện PPO (Stable-Baselines3) trên SafeRLShieldEnv KHÔNG có shield (SPEC §3).

- Đọc toàn bộ siêu tham số & đường dẫn từ `config/experiment.yaml` (`training:`), cho phép ghi đè qua CLI.
- Chạy trọn vẹn 1 lần theo 1 `seed` cố định (không resume checkpoint / không chia chặng).
- Tự động xuất tại `<run_dir>/<run_name>_seed<seed>/`:
    - `best_model.zip` (từ `EvalCallback` trên tập kịch bản đánh giá cố định)
    - `final_model.zip` (bản ở bước cuối)
    - `vec_normalize.pkl` (đồng bộ tại đúng thời điểm lưu `best_model.zip`) & `vec_normalize_final.pkl` nếu bật `use_vec_normalize`
    - `config_snapshot.yaml` (bản sao `experiment.yaml`, `policy.yaml` và cấu hình đã phân giải)
    - `tb/` (log TensorBoard: chuẩn PPO + `custom/effective_no_op_rate`, `custom/unsafe_proposal_rate`, `custom/availability_mean`)
    - `diag_progress.csv`, `meta.json`, `SHA256SUMS` (chuẩn LF)

Ví dụ chạy smoke test:
    python -m scripts.train_ppo_sim --smoke-test
"""
from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List, Optional

from sim.calibration import DEFAULT_EXPERIMENT_PATH, DEFAULT_POLICY_PATH, ROOT
from sim.callbacks import make_security_metrics_callback, make_sync_eval_callback
from sim.model_io import (
    git_commit,
    load_training_config,
    make_fixed_eval_env,
    save_config_snapshot,
    set_global_seeds,
    sha256_file,
)


def _write_sha256sums(out_dir: str, filenames: List[str]) -> None:
    lines = []
    for fn in sorted(filenames):
        fp = os.path.join(out_dir, fn)
        if os.path.isfile(fp):
            lines.append(f"{sha256_file(fp)}  {fn}")
    with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def _str2bool(v: str) -> bool:
    low = v.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise argparse.ArgumentTypeError(f"Giá trị boolean không hợp lệ: {v!r}")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Train PPO (SB3) trên SafeRLShieldEnv với TensorBoard & EvalCallback")
    p.add_argument("--config", default=DEFAULT_EXPERIMENT_PATH, help="Đường dẫn config/experiment.yaml")
    p.add_argument("--policy", default=DEFAULT_POLICY_PATH, help="Đường dẫn config/policy.yaml")
    p.add_argument("--run-dir", default=None, help="Thư mục gốc chứa run (mặc định đọc từ experiment.yaml: models)")
    p.add_argument("--run-name", default=None, help="Tên run (mặc định đọc từ experiment.yaml)")
    p.add_argument("--tb-log-dir", default=None, help="Thư mục TensorBoard (mặc định <run_path>/tb)")
    p.add_argument("--seed", type=int, default=None, help="Seed cố định cho random/numpy/torch/gymnasium")
    p.add_argument("--total-timesteps", "--steps", dest="total_timesteps", type=int, default=None)
    p.add_argument("--eval-freq", type=int, default=None)
    p.add_argument("--n-eval-episodes", type=int, default=None)
    p.add_argument("--eval-split", choices=("pilot", "heldout_sim"), default=None)
    p.add_argument("--use-vec-normalize", type=_str2bool, default=None, help="true/false: bật VecNormalize")
    p.add_argument("--early-stopping", type=_str2bool, default=None, help="true/false: bật StopTrainingOnNoModelImprovement")
    p.add_argument("--max-no-improvement-evals", type=int, default=None)
    p.add_argument("--lr", type=float, default=None, help="Learning rate PPO")
    p.add_argument("--ent-coef", type=float, default=None, help="Entropy coefficient PPO")
    p.add_argument("--n-steps", type=int, default=None, help="Rollout horizon n_steps")
    p.add_argument("--batch-size", type=int, default=None, help="Minibatch size")
    p.add_argument("--w-m", type=float, default=None, help="Ghi đè trọng số mitigation m")
    p.add_argument("--w-act", type=float, default=None, help="Ghi đè trọng số w_act")
    p.add_argument("--w-red", type=float, default=None, help="Ghi đè trọng số w_red (vd 0.02 / 0.05)")
    p.add_argument(
        "--smoke-test",
        action="store_true",
        help="Chạy smoke test nhanh (đọc từ training.smoke_test trong experiment.yaml: 4000 bước, eval mỗi 2000)",
    )
    return p


def resolve_training_config(args: argparse.Namespace) -> Dict[str, Any]:
    """Hợp nhất cấu hình từ `config/experiment.yaml` với các cờ ghi đè CLI."""
    cfg = load_training_config(args.config)

    if args.smoke_test:
        sm = cfg.get("smoke_test") or {}
        cfg["total_timesteps"] = int(sm.get("total_timesteps", 4000))
        cfg["eval"]["eval_freq"] = int(sm.get("eval_freq", 2000))
        cfg["eval"]["n_eval_episodes"] = int(sm.get("n_eval_episodes", 3))
        cfg["ppo"]["n_steps"] = int(sm.get("n_steps", 512))
        cfg["ppo"]["batch_size"] = int(sm.get("batch_size", 64))
        if args.run_name is None:
            cfg["run_name"] = f"{cfg['run_name']}_smoke"

    if args.run_dir is not None:
        cfg["run_dir"] = args.run_dir
    if args.run_name is not None:
        cfg["run_name"] = args.run_name
    if args.tb_log_dir is not None:
        cfg["tb_log_dir"] = args.tb_log_dir
    if args.seed is not None:
        cfg["seed"] = int(args.seed)
    if args.total_timesteps is not None:
        cfg["total_timesteps"] = int(args.total_timesteps)
    if args.eval_freq is not None:
        cfg["eval"]["eval_freq"] = int(args.eval_freq)
    if args.n_eval_episodes is not None:
        cfg["eval"]["n_eval_episodes"] = int(args.n_eval_episodes)
    if args.eval_split is not None:
        cfg["eval"]["split"] = args.eval_split
    if args.use_vec_normalize is not None:
        cfg["use_vec_normalize"] = bool(args.use_vec_normalize)
    if args.early_stopping is not None:
        cfg["early_stopping"]["enabled"] = bool(args.early_stopping)
    if args.max_no_improvement_evals is not None:
        cfg["early_stopping"]["max_no_improvement_evals"] = int(args.max_no_improvement_evals)
    if args.lr is not None:
        cfg["ppo"]["learning_rate"] = float(args.lr)
    if args.ent_coef is not None:
        cfg["ppo"]["ent_coef"] = float(args.ent_coef)
    if args.n_steps is not None:
        cfg["ppo"]["n_steps"] = int(args.n_steps)
    if args.batch_size is not None:
        cfg["ppo"]["batch_size"] = int(args.batch_size)

    return cfg


def run_training(args: argparse.Namespace) -> str:
    try:
        from stable_baselines3 import PPO
        from stable_baselines3.common.callbacks import CallbackList
        from stable_baselines3.common.monitor import Monitor
        from stable_baselines3.common.vec_env import DummyVecEnv, VecNormalize
    except ImportError as exc:
        raise SystemExit(
            "Thiếu thư viện train (gymnasium / torch / stable-baselines3 / tensorboard). "
            "Cài bằng: pip install -r requirements-train.txt"
        ) from exc

    from sim.env import SafeRLShieldEnv

    cfg = resolve_training_config(args)
    seed = int(cfg["seed"])
    set_global_seeds(seed)

    run_folder_name = f"{cfg['run_name']}_seed{seed}"
    run_root = cfg["run_dir"]
    if not os.path.isabs(run_root):
        run_root = os.path.join(ROOT, run_root)
    out_dir = os.path.join(run_root, run_folder_name)
    os.makedirs(out_dir, exist_ok=True)

    tb_dir = cfg.get("tb_log_dir") or os.path.join(out_dir, "tb")
    if not os.path.isabs(tb_dir):
        tb_dir = os.path.join(ROOT, tb_dir)
    os.makedirs(tb_dir, exist_ok=True)

    reward_overrides: Dict[str, float] = {}
    if args.w_m is not None:
        reward_overrides["m"] = args.w_m
    if args.w_act is not None:
        reward_overrides["w_act"] = args.w_act
    if args.w_red is not None:
        reward_overrides["w_red"] = args.w_red

    # 1) Tạo môi trường train (KHÔNG shield, SPEC §3) và cố định seed Gymnasium
    def _make_train():
        env = SafeRLShieldEnv(
            config_path=args.config,
            policy_path=args.policy,
            reward_weights=reward_overrides or None,
        )
        env.reset(seed=seed)
        return Monitor(env, filename=os.path.join(out_dir, "train.monitor.csv"))

    train_env: Any = DummyVecEnv([_make_train])

    # 2) Tạo môi trường eval tách biệt trên tập kịch bản cố định
    def _make_eval():
        env = make_fixed_eval_env(
            split=cfg["eval"]["split"],
            config_path=args.config,
            policy_path=args.policy,
            reward_weights=reward_overrides or None,
        )
        return Monitor(env)

    eval_env: Any = DummyVecEnv([_make_eval])

    use_vn = bool(cfg["use_vec_normalize"])
    if use_vn:
        train_env = VecNormalize(train_env, norm_obs=True, norm_reward=True, clip_obs=10.0)
        eval_env = VecNormalize(eval_env, norm_obs=True, norm_reward=False, training=False, clip_obs=10.0)

    # 3) Lưu config_snapshot.yaml trước khi train để đảm bảo tái lập
    save_config_snapshot(
        out_dir,
        experiment_path=args.config,
        policy_path=args.policy,
        resolved_training={**cfg, "tb_log_dir_resolved": tb_dir, "reward_overrides": reward_overrides},
        extra={"smoke_test": bool(args.smoke_test)},
    )

    # 4) Callbacks: Custom security metrics (TensorBoard + CSV) + EvalCallback (best_model.zip + VecNormalize + EarlyStopping)
    sec_cb = make_security_metrics_callback(diag_csv_path=os.path.join(out_dir, "diag_progress.csv"))
    eval_cb = make_sync_eval_callback(
        eval_env,
        best_model_save_path=out_dir,
        log_path=out_dir,
        eval_freq=int(cfg["eval"]["eval_freq"]),
        n_eval_episodes=int(cfg["eval"]["n_eval_episodes"]),
        deterministic=bool(cfg["eval"]["deterministic"]),
        early_stopping_enabled=bool(cfg["early_stopping"]["enabled"]),
        max_no_improvement_evals=int(cfg["early_stopping"]["max_no_improvement_evals"]),
        min_evals=int(cfg["early_stopping"]["min_evals"]),
        verbose=1,
    )
    callbacks = CallbackList([sec_cb, eval_cb])

    # 5) Khởi tạo & huấn luyện PPO trên CPU
    ppo_cfg = cfg["ppo"]
    model = PPO(
        "MlpPolicy",
        train_env,
        learning_rate=float(ppo_cfg["learning_rate"]),
        n_steps=int(ppo_cfg["n_steps"]),
        batch_size=int(ppo_cfg["batch_size"]),
        n_epochs=int(ppo_cfg["n_epochs"]),
        gamma=float(ppo_cfg["gamma"]),
        gae_lambda=float(ppo_cfg["gae_lambda"]),
        ent_coef=float(ppo_cfg["ent_coef"]),
        seed=seed,
        tensorboard_log=tb_dir,
        device="cpu",
        verbose=1,
    )

    model.learn(
        total_timesteps=int(cfg["total_timesteps"]),
        callback=callbacks,
        tb_log_name=run_folder_name,
    )

    # 6) Lưu final_model.zip (+ vec_normalize_final.pkl nếu bật)
    final_model_path = os.path.join(out_dir, "final_model.zip")
    model.save(final_model_path)
    if use_vn:
        train_env.save(os.path.join(out_dir, "vec_normalize_final.pkl"))
        # Phòng trường hợp chưa kịp lưu best (vd eval_freq > total_timesteps)
        if not os.path.isfile(os.path.join(out_dir, "vec_normalize.pkl")):
            train_env.save(os.path.join(out_dir, "vec_normalize.pkl"))

    meta = {
        "run_name": run_folder_name,
        "train_seed": seed,
        "total_timesteps_target": int(cfg["total_timesteps"]),
        "total_timesteps_actual": int(model.num_timesteps),
        "smoke_test": bool(args.smoke_test),
        "shield_in_training": False,
        "use_vec_normalize": use_vn,
        "action_space": "Discrete(22)",
        "observation_space": "Box(0,1,(18,),float32)",
        "tb_log_dir": tb_dir,
        "commit": git_commit(),
        "hashes": {
            "sim/env.py": sha256_file(os.path.join(ROOT, "sim", "env.py")),
            "config/experiment.yaml": sha256_file(args.config),
            "config/policy.yaml": sha256_file(args.policy),
        },
    }
    with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, indent=2, ensure_ascii=False)
        f.write("\n")

    artifacts = [
        "best_model.zip",
        "final_model.zip",
        "vec_normalize.pkl",
        "vec_normalize_final.pkl",
        "config_snapshot.yaml",
        "meta.json",
        "diag_progress.csv",
        "train.monitor.csv",
    ]
    _write_sha256sums(out_dir, artifacts)

    train_env.close()
    eval_env.close()
    print(f"Hoàn tất huấn luyện! Kết quả lưu tại: {out_dir}")
    print(f"TensorBoard log dir: {tb_dir}")
    return out_dir


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    run_training(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
