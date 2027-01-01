"""Chấm held-out (#63) và tỉ lệ hạn chế nhầm benign gửi nhiều (#66). Chỉ là sim, KHÔNG phải số RQ.
    python -m scripts.eval_heldout --out results/heldout_sim
Mỗi tổ hợp 8 episode, seed 10000..10007 cho mọi tập; policy argmax từ policy.npz (như lab)."""
import argparse, json
from itertools import combinations
from pathlib import Path

import numpy as np

from contract.actions import ACTIONS, SLOT_INDEX
from lab.ppo_policy import NumpyPpo
from scripts.make_heldout import OUT as HELDOUT, attack_combos, is_lab
from sim.env import LAB_HTTP_LEVEL, SafeRLShieldEnv, _attack_flows

SEEDS = range(10000, 10008)
LAB_HEAVY_PPS = 306.0


class SteadyHeavyEnv(SafeRLShieldEnv):
    """Benign gửi nhiều ổn định quanh mức đo ở lab (100 users mỗi host)."""
    def _sample(self, kind, level):
        if kind != "benign_heavy":
            return super()._sample(kind, level)
        pps, conn = super()._sample("benign", level)
        k = LAB_HEAVY_PPS / float(np.mean(self.cal.benign_pps))
        return k * pps, k * conn


def episode(env, policy, flows, seed):
    obs, _ = env.reset(seed=seed, options={"flows": flows})
    benign = {f[0] for f in flows if f[1].startswith("benign")}
    total, done, m, b, steps_hit, orders = 0.0, False, [], [], 0, 0
    while not done:
        a = policy.act(obs.tolist())
        act = ACTIONS[a]
        if act.op in ("rate_limit", "block") and (act.prefix == 24 or SLOT_INDEX[act.target] in benign):
            orders += 1
        obs, r, term, trunc, info = env.step(a)
        done = term or trunc
        total += r
        b.append(info["reward_terms"]["B"])
        if info["attack_active"]:
            m.append(info["reward_terms"]["M"])
        # restrict_state trong info là trạng thái sau khi trừ thời hạn; executed rule 60s vẫn còn
        steps_hit += sum(info["restrict_state"][s] > 0 for s in benign)
    return {"reward": total, "mitigation": float(np.mean(m)) if m else None, "benign_impact": float(np.mean(b)),
            "hit_episode": float(orders > 0), "hit_step_share": steps_hit / (len(benign) * env.max_steps)}


def score(env, policy, flow_sets):
    """Trung bình theo tổ hợp; khoảng tin cậy 95% bootstrap theo tổ hợp (#63)."""
    rows = []
    for flows in flow_sets:
        eps = [episode(env, policy, flows, s) for s in SEEDS]
        rows.append({k: (float(np.mean([e[k] for e in eps])) if eps[0][k] is not None else None) for k in eps[0]})
    out = {"combos": len(rows)}
    rng = np.random.default_rng(0)
    for k in rows[0]:
        if rows[0][k] is None:
            continue
        v = np.array([r[k] for r in rows])
        boot = v[rng.integers(len(v), size=(2000, len(v)))].mean(axis=1)
        out[k] = round(float(v.mean()), 4)
        out[k + "_ci95"] = [round(float(np.percentile(boot, q)), 4) for q in (2.5, 97.5)]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="policy.npz")
    ap.add_argument("--out", required=True, help="file JSON kết quả")
    ap.add_argument("--heavy-only", action="store_true")
    args = ap.parse_args()
    policy = NumpyPpo.from_npz(args.model)
    env = SafeRLShieldEnv()
    cal, end = env.cal, env.cal.steps
    result = {"model": args.model, "seeds": [SEEDS.start, SEEDS.stop - 1]}

    def build(c):
        kind, level, benign, attackers = c
        return [(s, "benign", 0, 0, end) for s in benign] + _attack_flows(cal, attackers, kind, level)

    pairs = list(combinations(range(4), 2))
    heavy = [[(s, "benign_heavy", 0, 0, end) for s in p] for p in pairs]
    heavy_flood = [h + _attack_flows(cal, [a], "http_flood", LAB_HTTP_LEVEL)
                   for h, p in zip(heavy, pairs) for a in range(4) if a not in p]
    if not args.heavy_only:
        combos = attack_combos(cal)
        hidden = set(json.loads(HELDOUT.read_text(encoding="utf-8"))["combos"])
        groups = {"learned_attack_60": [c for k, c in combos.items() if k not in hidden],
                  "heldout_30": [c for k, c in combos.items() if k in hidden],
                  "lab_15": [c for c in combos.values() if is_lab(c)]}
        for name, cs in groups.items():
            result[name] = score(env, policy, [build(c) for c in cs])
        for name in ("learned_attack_60", "heldout_30"):
            for kind, level in sorted({(c[0], c[1]) for c in groups[name]}):
                result[f"{name}/{kind}:{level}"] = score(env, policy, [build(c) for c in groups[name]
                                                                       if (c[0], c[1]) == (kind, level)])
        result["benign_only_6"] = score(env, policy, [[(s, "benign", 0, 0, end) for s in p] for p in pairs])
    result["heavy_6"] = score(env, policy, heavy)
    result["heavy_flood_12"] = score(env, policy, heavy_flood)
    steady = SteadyHeavyEnv()
    result["steady306_6"] = score(steady, policy, heavy)
    result["steady306_flood_12"] = score(steady, policy, heavy_flood)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
    for k, v in result.items():
        if isinstance(v, dict) and "/" not in k:
            print(k, {x: y for x, y in v.items() if not x.endswith("ci95")})


if __name__ == "__main__":
    main()
