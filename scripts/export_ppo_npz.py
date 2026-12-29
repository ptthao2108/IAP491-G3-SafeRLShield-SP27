"""Xuất policy PPO của SB3 (MlpPolicy 18 -> 64 -> 64 -> 22, tanh) ra .npz để controller chạy bằng numpy.

    python -m scripts.export_ppo_npz --model models/model1/model.zip --model-id model1 --train-seed 0 \
        --out models/model1/policy.npz --golden tests/fixtures/ppo_model1_golden.json

Chỉ script này cần torch và stable-baselines3; image controller (pyyaml, numpy) không cần.
`--golden` ghi cặp (obs, action, logits) do chính SB3 tính, để test so numpy với SB3 mà không cần torch.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from lab.ppo_policy import HIDDEN, N_ACTIONS, OBSERVATION_DIM, sha256_file

GOLDEN_CASES = 300
GOLDEN_SEED = 12345


def _golden_obs(rng: np.random.Generator) -> np.ndarray:
    """Một nửa dòng thưa như traffic thật (đa số slot yên, vài chiều lớn), một nửa phủ đều [0, 1], kèm biên 0 và 1."""
    dense = rng.random((GOLDEN_CASES // 2, OBSERVATION_DIM))
    sparse = rng.random((GOLDEN_CASES // 2 - 2, OBSERVATION_DIM)) * (rng.random((GOLDEN_CASES // 2 - 2, OBSERVATION_DIM)) < 0.25)
    edges = np.stack([np.zeros(OBSERVATION_DIM), np.ones(OBSERVATION_DIM)])
    return np.concatenate([dense, sparse, edges]).astype(np.float32)


def export(model_path: Path, model_id: str, train_seed: int, out: Path, golden: Path | None) -> None:
    import torch
    from stable_baselines3 import PPO

    model = PPO.load(str(model_path), device="cpu")
    sd = {k: v.detach().cpu().numpy().astype(np.float32) for k, v in model.policy.state_dict().items()}
    want = {"mlp_extractor.policy_net.0.weight": (HIDDEN, OBSERVATION_DIM), "mlp_extractor.policy_net.2.weight": (HIDDEN, HIDDEN),
            "action_net.weight": (N_ACTIONS, HIDDEN)}
    for key, shape in want.items():
        if sd[key].shape != shape:
            raise ValueError(f"{key} có dạng {sd[key].shape}, cần {shape}: model không phải MlpPolicy {OBSERVATION_DIM}-{HIDDEN}-{HIDDEN}-{N_ACTIONS}")
    if model.policy.net_arch != {"pi": [HIDDEN, HIDDEN], "vf": [HIDDEN, HIDDEN]}:
        raise ValueError(f"net_arch {model.policy.net_arch!r} không phải [{HIDDEN}, {HIDDEN}]")
    if not isinstance(model.policy.mlp_extractor.policy_net[1], torch.nn.Tanh):
        raise ValueError("activation không phải Tanh")
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez(out, w0=sd["mlp_extractor.policy_net.0.weight"], b0=sd["mlp_extractor.policy_net.0.bias"],
             w1=sd["mlp_extractor.policy_net.2.weight"], b1=sd["mlp_extractor.policy_net.2.bias"],
             wa=sd["action_net.weight"], ba=sd["action_net.bias"],
             source_sha256=np.array(sha256_file(model_path)), model_id=np.array(model_id),
             train_seed=np.array(int(train_seed)))
    if golden is None:
        return
    obs = _golden_obs(np.random.default_rng(GOLDEN_SEED))
    actions, _ = model.predict(obs, deterministic=True)
    with torch.no_grad():
        logits = model.policy.get_distribution(torch.as_tensor(obs)).distribution.logits.numpy()
    golden.parent.mkdir(parents=True, exist_ok=True)
    golden.write_text(json.dumps({
        "source_sha256": sha256_file(model_path), "note": "do stable-baselines3 tính, deterministic=True",
        "obs": np.round(obs.astype(np.float64), 8).tolist(), "actions": [int(a) for a in actions],
        "logits_first_20": np.round(logits[:20].astype(np.float64), 5).tolist()}), encoding="utf-8")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--model-id", required=True)
    ap.add_argument("--train-seed", required=True, type=int)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--golden", type=Path, default=None)
    args = ap.parse_args()
    export(args.model, args.model_id, args.train_seed, args.out, args.golden)
    print(f"đã ghi {args.out}" + (f" và {args.golden}" if args.golden else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
