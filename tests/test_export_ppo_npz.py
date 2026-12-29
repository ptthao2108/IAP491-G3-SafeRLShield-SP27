"""scripts/export_ppo_npz.py dùng chung hằng số và hàm băm với bộ nạp lab/ppo_policy.py, để hai bên không lệch nhau
khi observation đổi số chiều (#29). Không cần torch hay stable-baselines3."""
import hashlib

import numpy as np

from lab import ppo_policy
from scripts import export_ppo_npz


def test_exporter_shares_the_loaders_shape_constants():
    assert export_ppo_npz.OBSERVATION_DIM is ppo_policy.OBSERVATION_DIM
    assert (export_ppo_npz.HIDDEN, export_ppo_npz.N_ACTIONS) == (ppo_policy.HIDDEN, ppo_policy.N_ACTIONS)


def test_golden_observations_have_the_loaders_width():
    obs = export_ppo_npz._golden_obs(np.random.default_rng(0))
    assert obs.shape == (export_ppo_npz.GOLDEN_CASES, ppo_policy.OBSERVATION_DIM)


def test_exporter_and_loader_hash_a_file_the_same_way(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"model" * 1000)
    assert export_ppo_npz.sha256_file(f) == ppo_policy.sha256_file(f) == hashlib.sha256(f.read_bytes()).hexdigest()
