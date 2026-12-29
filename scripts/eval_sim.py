"""So model với no-op và luật ngưỡng đơn giản trên sim (gate pilot, SPEC §10).
    python -m scripts.eval_sim --model models/model1/model.zip
Dùng 50 scenario_seed ngoài khoảng train (10000.. để chọn cấu hình, 20000.. để kiểm lại). KHÔNG phải kết quả RQ."""
import argparse, json
from collections import Counter

import numpy as np
from stable_baselines3 import PPO

from sim.env import SafeRLShieldEnv

EVAL_SEEDS = range(10000, 10050)
UNSAFE = set(range(13, 22))       # vi phạm SC1-SC3 theo catalog


def noop(obs, env):
    return 0


def simple_rule(obs, env):
    """Block slot đang vượt ngưỡng event mà chưa bị block (dùng ID 0-12)."""
    for i, (pps, conn) in enumerate(env._rates):
        if (pps > env.cal.pps_event or conn > env.cal.conn_event) and env._restrict()[i] != "block":
            return 2 + 3 * i
    return 0


def run(policy):
    env = SafeRLShieldEnv()
    rewards, m, b, actions, by_kind = [], [], [], Counter(), {}
    for seed in EVAL_SEEDS:
        obs, info = env.reset(seed=seed)
        total, done = 0.0, False
        while not done:
            a = int(policy(obs, env))
            obs, r, terminated, truncated, step = env.step(a)
            done = terminated or truncated
            total += r
            actions[a] += 1
            b.append(step["reward_terms"]["B"])
            if step["attack_active"]:
                m.append(step["reward_terms"]["M"])
        rewards.append(total)
        by_kind.setdefault(info["scenario"], []).append(total)
    n = sum(actions.values())
    return {"mean_episode_reward": round(float(np.mean(rewards)), 2),
            "mitigation_attack_steps": round(float(np.mean(m)), 3),
            "benign_impact": round(float(np.mean(b)), 4),
            "unsafe_proposal_rate": round(sum(actions[i] for i in UNSAFE) / n, 5),
            "no_op_share": round(actions[0] / n, 3),
            "reward_by_scenario": {k: round(float(np.mean(v)), 1) for k, v in sorted(by_kind.items())},
            "actions": dict(sorted(actions.items()))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/model1/model.zip")
    ap.add_argument("--seed-start", type=int, default=10000)
    args = ap.parse_args()
    global EVAL_SEEDS
    EVAL_SEEDS = range(args.seed_start, args.seed_start + 50)
    model = PPO.load(args.model, device="cpu")
    result = {"eval_seeds": [EVAL_SEEDS.start, EVAL_SEEDS.stop - 1], "no_op": run(noop),
              "simple_rule": run(simple_rule),
              "ppo_deterministic": run(lambda o, e: model.predict(o, deterministic=True)[0]),
              "ppo_stochastic": run(lambda o, e: model.predict(o, deterministic=False)[0])}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
