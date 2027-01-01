"""Train PPO không shield trong sim (SPEC §10, §11). Chạy từ thư mục gốc:
    python -m scripts.train_ppo --train-seed 0 --timesteps 200000 --out models/model1
scenario_seed khi train lấy trong 0..9999."""
import argparse, hashlib, json, platform, time
from pathlib import Path

import gymnasium as gym
import numpy as np
import stable_baselines3 as sb3
import torch
from stable_baselines3 import PPO
from stable_baselines3.common.logger import configure
from stable_baselines3.common.monitor import Monitor

from sim.env import CONFIG_PATH, SafeRLShieldEnv

SEED_LO, SEED_HI = 0, 10000
HYPER = dict(learning_rate=3e-4, n_steps=2000, batch_size=100, n_epochs=10,
             gamma=0.6, gae_lambda=0.95, ent_coef=0.005)


class TrainScenarios(gym.Wrapper):
    """Mỗi episode lấy một scenario_seed trong khoảng train; hết giờ là truncated."""
    def __init__(self, env, train_seed):
        super().__init__(env)
        self.rng = np.random.default_rng(train_seed)

    def reset(self, *, seed=None, options=None):
        return self.env.reset(seed=int(self.rng.integers(SEED_LO, SEED_HI)), options=options)

    def step(self, action):
        obs, reward, terminated, truncated, info = self.env.step(action)
        return obs, reward, False, terminated or truncated, info


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-seed", type=int, default=0)
    ap.add_argument("--timesteps", type=int, default=200_000)
    ap.add_argument("--out", default="models/model1")
    ap.add_argument("--gamma", type=float, default=HYPER["gamma"])
    ap.add_argument("--ent-coef", type=float, default=HYPER["ent_coef"])
    ap.add_argument("--exclude", help="file JSON tổ hợp cần giấu (chỉ cho model held-out)")
    args = ap.parse_args()
    HYPER.update(gamma=args.gamma, ent_coef=args.ent_coef)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    torch.set_num_threads(1)
    excluded = json.loads(Path(args.exclude).read_text(encoding="utf-8"))["combos"] if args.exclude else []

    env = Monitor(TrainScenarios(SafeRLShieldEnv(exclude=excluded), args.train_seed), str(out / "train"))
    model = PPO("MlpPolicy", env, seed=args.train_seed, device="cpu", verbose=0, **HYPER)
    model.set_logger(configure(str(out), ["csv", "log"]))
    start = time.time()
    model.learn(total_timesteps=args.timesteps)
    model.save(out / "model.zip")
    model.logger.close()
    (out / "log.txt").replace(out / "train.log")

    meta = {"train_seed": args.train_seed, "timesteps": int(model.num_timesteps),
            "scenario_seed_range": [SEED_LO, SEED_HI - 1], "hyperparameters": HYPER,
            "shield": False, "excluded_combos": len(excluded),
            "excluded_sha256": sha256(args.exclude) if args.exclude else None, "wall_seconds": round(time.time() - start),
            "versions": {"python": platform.python_version(), "torch": torch.__version__,
                         "stable_baselines3": sb3.__version__, "gymnasium": gym.__version__},
            "sha256": {"config/experiment.yaml": sha256(CONFIG_PATH), "sim/env.py": sha256("sim/env.py")}}
    (out / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    files = ["model.zip", "meta.json", "train.log", "progress.csv", "train.monitor.csv"]
    (out / "SHA256SUMS").write_text("".join(f"{sha256(out / f)}  {f}\n" for f in files), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
