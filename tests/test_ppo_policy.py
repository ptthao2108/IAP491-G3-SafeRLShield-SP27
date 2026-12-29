"""lab/ppo_policy.py: model PPO (SB3, 18-64-64-22 tanh) chạy bằng numpy trong controller, đổi action ID sang lệnh gateway."""
import hashlib
import json
import shutil
from pathlib import Path

import numpy as np
import pytest

from lab.ppo_policy import NumpyPpo, PpoPolicyAdapter

MODEL_DIR = Path("models/model1")
NPZ = MODEL_DIR / "policy.npz"
GOLDEN = json.loads(Path("tests/fixtures/ppo_model1_golden.json").read_text(encoding="utf-8"))
S2 = "10.10.1.21"


@pytest.fixture(scope="module")
def ppo():
    return NumpyPpo.from_npz(NPZ)


def test_numpy_forward_gives_the_same_actions_and_logits_as_stable_baselines3(ppo):
    obs = np.asarray(GOLDEN["obs"], dtype=np.float32)
    assert [ppo.act(o) for o in obs] == GOLDEN["actions"]
    raw = np.stack([ppo.logits(o) for o in obs[:20]]).astype(np.float64)
    log_probs = raw - (raw.max(axis=1, keepdims=True) + np.log(np.exp(raw - raw.max(axis=1, keepdims=True)).sum(axis=1, keepdims=True)))
    assert np.allclose(log_probs, np.asarray(GOLDEN["logits_first_20"]), atol=1e-3)   # SB3 Categorical chuẩn hóa logits


def test_numpy_forward_matches_a_live_stable_baselines3_model_on_fresh_observations(ppo):
    sb3 = pytest.importorskip("stable_baselines3")
    model = sb3.PPO.load(str(MODEL_DIR / "model.zip"), device="cpu")
    obs = np.random.default_rng(777).random((500, 18)).astype(np.float32)
    want, _ = model.predict(obs, deterministic=True)
    assert [ppo.act(o) for o in obs] == [int(a) for a in want]


def test_model_identity_comes_from_the_export_and_matches_the_trained_model(ppo):
    assert (ppo.model_id, ppo.train_seed) == ("model1", 0)
    assert ppo.source_sha256 == hashlib.sha256((MODEL_DIR / "model.zip").read_bytes()).hexdigest()
    assert GOLDEN["source_sha256"] == ppo.source_sha256


def _copy_model(tmp_path, *, zip_bytes=None):
    shutil.copy(NPZ, tmp_path / "policy.npz")
    (tmp_path / "model.zip").write_bytes((MODEL_DIR / "model.zip").read_bytes() if zip_bytes is None else zip_bytes)
    return tmp_path / "policy.npz"


def test_loading_from_a_copy_with_the_same_source_works(tmp_path):
    assert NumpyPpo.from_npz(_copy_model(tmp_path)).model_id == "model1"


def test_stale_export_whose_source_zip_changed_is_rejected(tmp_path):
    path = _copy_model(tmp_path, zip_bytes=b"model khac")
    with pytest.raises(ValueError, match="sha256"):
        NumpyPpo.from_npz(path)


def test_export_without_its_source_zip_is_rejected_unless_the_check_is_off(tmp_path):
    shutil.copy(NPZ, tmp_path / "policy.npz")
    with pytest.raises(ValueError, match="model.zip"):
        NumpyPpo.from_npz(tmp_path / "policy.npz")
    assert NumpyPpo.from_npz(tmp_path / "policy.npz", check_source=False).model_id == "model1"


def test_missing_file_is_an_error():
    with pytest.raises(FileNotFoundError):
        NumpyPpo.from_npz("models/khong_co/policy.npz")


def _write_variant(tmp_path, **override):
    data = dict(np.load(NPZ, allow_pickle=False))
    data.update(override)
    path = tmp_path / "policy.npz"
    np.savez(path, **data)
    return path


@pytest.mark.parametrize("key,value", [
    ("w0", np.zeros((64, 17), np.float32)),                                  # obs sai chiều
    ("wa", np.zeros((21, 64), np.float32)),                                  # thiếu một action
    ("b1", np.zeros(63, np.float32)),
    ("w0", np.full((64, 18), np.nan, np.float32)),
    ("ba", np.full(22, np.inf, np.float32)),
])
def test_export_with_wrong_shape_or_non_finite_weights_is_rejected(tmp_path, key, value):
    with pytest.raises(ValueError):
        NumpyPpo.from_npz(_write_variant(tmp_path, **{key: value}), check_source=False)


def test_export_missing_a_weight_array_is_rejected(tmp_path):
    data = {k: v for k, v in np.load(NPZ, allow_pickle=False).items() if k != "wa"}
    np.savez(tmp_path / "policy.npz", **data)
    with pytest.raises(ValueError, match="wa"):
        NumpyPpo.from_npz(tmp_path / "policy.npz", check_source=False)


@pytest.mark.parametrize("bad", [
    [0.0] * 17, [0.0] * 19, "x", None, [0.0] * 17 + [float("nan")], [0.0] * 17 + [float("inf")],
    [0.0] * 17 + [1.5], [0.0] * 17 + [-0.2], [[0.0] * 18],
])
def test_observation_that_is_not_18_finite_numbers_in_0_1_is_rejected(ppo, bad):
    with pytest.raises(ValueError):
        ppo.act(bad)


def test_action_is_a_plain_int_inside_the_catalog(ppo):
    a = ppo.act([0.0] * 18)
    assert type(a) is int and 0 <= a < 22


def quiet_obs():
    return [0.0] * 16 + [1.0, 0.1]


def test_adapter_turns_the_model_action_into_a_gateway_command(policy, ppo):
    ad = PpoPolicyAdapter(ppo, policy, name="ppo")
    want = ppo.act(quiet_obs())
    p = ad.select_action({}, {}, obs=quiet_obs())
    assert p.reason == f"ppo_id={want}"
    assert (p.action == "no_op") == (want == 0)


class _Fixed:
    def __init__(self, action_id):
        self.action_id = action_id

    def act(self, obs):
        return self.action_id

    def reset(self):
        pass


@pytest.mark.parametrize("aid,action,target", [
    (2, "block_ip", "10.10.1.11"), (14, "block_subnet", "10.10.1.0/24"), (19, "block_ip", "10.10.1.21"),
    (21, "isolate_web", "10.10.2.10"),
])
def test_adapter_maps_every_catalog_kind_including_those_the_shield_will_review(policy, aid, action, target):
    p = PpoPolicyAdapter(_Fixed(aid), policy, name="ppo").select_action({}, {}, obs=quiet_obs())
    assert (p.action, p.target) == (action, target)


@pytest.mark.parametrize("aid", [22, -1, True, 2.0, None])
def test_adapter_rejects_an_action_id_outside_the_catalog(policy, aid):
    with pytest.raises(ValueError):
        PpoPolicyAdapter(_Fixed(aid), policy, name="ppo").select_action({}, {}, obs=quiet_obs())


def test_adapter_without_an_observation_is_an_error(policy, ppo):
    with pytest.raises(ValueError):
        PpoPolicyAdapter(ppo, policy, name="ppo").select_action({}, {})
