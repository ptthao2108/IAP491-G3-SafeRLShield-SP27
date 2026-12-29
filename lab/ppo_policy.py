"""Model PPO (SB3 MlpPolicy 18-64-64-22, tanh) chạy bằng numpy để controller không cần torch.

File .npz do `scripts/export_ppo_npz.py` ghi từ `model.zip`. Action là argmax logits (deterministic, như `eval_sim`).
Loader từ chối file thiếu mảng, sai dạng, trọng số không hữu hạn, hoặc `model.zip` cạnh nó đã đổi so với lúc xuất.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from contract.observation import OBSERVATION_DIM
from lab.id_policy import IdPolicyAdapter

N_ACTIONS = 22
HIDDEN = 64
_SHAPES = {"w0": (HIDDEN, OBSERVATION_DIM), "b0": (HIDDEN,), "w1": (HIDDEN, HIDDEN), "b1": (HIDDEN,),
           "wa": (N_ACTIONS, HIDDEN), "ba": (N_ACTIONS,)}
_EPS = 1e-6


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class NumpyPpo:
    def __init__(self, weights: dict, *, model_id: str, train_seed: int, source_sha256: str) -> None:
        for key, shape in _SHAPES.items():
            if key not in weights:
                raise ValueError(f"thiếu mảng {key!r}")
            arr = np.asarray(weights[key], dtype=np.float32)
            if arr.shape != shape:
                raise ValueError(f"mảng {key!r} có dạng {arr.shape}, cần {shape}")
            if not np.isfinite(arr).all():
                raise ValueError(f"mảng {key!r} có giá trị không hữu hạn")
            setattr(self, f"_{key}", arr)
        self.model_id, self.train_seed, self.source_sha256 = model_id, int(train_seed), source_sha256

    @classmethod
    def from_npz(cls, path, *, check_source: bool = True) -> "NumpyPpo":
        path = Path(path)
        with np.load(path, allow_pickle=False) as data:     # FileNotFoundError nếu không có file
            names = set(data.files)
            for key in ("source_sha256", "model_id", "train_seed"):
                if key not in names:
                    raise ValueError(f"thiếu trường {key!r} trong {path}")
            weights = {k: data[k] for k in names & set(_SHAPES)}
            meta = dict(model_id=str(data["model_id"]), train_seed=int(data["train_seed"]),
                        source_sha256=str(data["source_sha256"]))
        if check_source:
            zip_path = path.with_name("model.zip")
            if not zip_path.is_file():
                raise ValueError(f"không có {zip_path} để đối chiếu sha256 với bản đã xuất")
            if sha256_file(zip_path) != meta["source_sha256"]:
                raise ValueError(f"sha256 của {zip_path} khác bản đã xuất ra {path}: xuất lại bằng scripts/export_ppo_npz.py")
        return cls(weights, **meta)

    def _check_obs(self, obs: Any) -> np.ndarray:
        if obs is None or isinstance(obs, (str, bytes)):
            raise ValueError(f"obs phải là dãy {OBSERVATION_DIM} số, nhận {type(obs).__name__}")
        try:
            x = np.asarray(obs, dtype=np.float32)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"obs phải là dãy {OBSERVATION_DIM} số: {exc}") from exc
        if x.shape != (OBSERVATION_DIM,):
            raise ValueError(f"obs phải có dạng ({OBSERVATION_DIM},), nhận {x.shape}")
        if not np.isfinite(x).all() or x.min() < -_EPS or x.max() > 1 + _EPS:
            raise ValueError("obs phải hữu hạn và nằm trong [0, 1] (model train trên Box(0, 1))")
        return x

    def logits(self, obs: Sequence[float]) -> np.ndarray:
        h = np.tanh(self._w0 @ self._check_obs(obs) + self._b0)
        h = np.tanh(self._w1 @ h + self._b1)
        return self._wa @ h + self._ba

    def act(self, obs: Sequence[float]) -> int:
        return int(np.argmax(self.logits(obs)))


class PpoPolicyAdapter(IdPolicyAdapter):
    """Như `IdPolicyAdapter` nhưng model nhận nguyên vector observation, không tách theo slot."""

    def _inner_input(self, obs: Any) -> Any:
        return obs

    def reset(self) -> None:
        pass            # model không giữ trạng thái giữa các bước

    @property
    def model_info(self) -> dict:
        return {"model_id": self.inner.model_id, "train_seed": self.inner.train_seed,
                "source_sha256": self.inner.source_sha256}
