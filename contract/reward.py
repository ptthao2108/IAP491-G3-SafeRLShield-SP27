"""Reward theo SPEC §10: r = m·M − b·B − a·A − rule·R − prot·P − viol·V − w_act·act − w_red·red.

M mitigation, B benign impact, A mất availability và latency, R chi phí giữ rule,
P chạm protected host (giữ, #24), V vượt scope hoặc thời hạn (giữ, #24; RC-302 tách riêng mặc định).
Hai tham số tùy chọn pilot (O24/Y11): `w_act` (hành động khác no_op) và `w_red` (hành động dư thừa/vô nghĩa
như unblock slot rỗng), đọc từ `config/experiment.yaml` với giá trị mặc định = 0.0.

Tương thích ngược với `dev`:
  - `WEIGHTS` giữ nguyên dict 6 hạng gốc có dấu (`M`, `B`, `A`, `R`, `P`, `V`).
  - `compute(m)` với 1 tham số vẫn chạy y hệt bản `dev` (thiếu hạng trong 6 hạng gốc -> KeyError).
"""
from __future__ import annotations

import math
import os
from typing import Mapping, Optional

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXPERIMENT_PATH = os.path.join(ROOT, "config", "experiment.yaml")

# Giữ nguyên 6 hạng gốc SPEC §10 (dấu nằm trong WEIGHTS) để tương thích ngược trên nhánh dev
WEIGHTS: dict[str, float] = {"M": 1.0, "B": -2.0, "A": -3.0, "R": -0.1, "P": -10.0, "V": -1.0}

# Ánh xạ tên dương trong config/experiment.yaml -> (khóa có dấu, hệ số dấu)
_CONFIG_KEY_MAP = {
    "m": ("M", 1.0),
    "b": ("B", -1.0),
    "a": ("A", -1.0),
    "rule": ("R", -1.0),
    "prot": ("P", -1.0),
    "viol": ("V", -1.0),
}

DEFAULT_SHAPING_WEIGHTS: dict[str, float] = {"w_act": 0.0, "w_red": 0.0}


def load_reward_weights(config_path: Optional[str] = None) -> dict[str, float]:
    """Đọc trọng số từ `config/experiment.yaml` (`chosen.reward_weights`).

    Trả về dict gồm các khóa chuẩn `m, b, a, rule, prot, viol, w_act, w_red` (đều là độ lớn không âm).
    """
    out = {"m": 1.0, "b": 2.0, "a": 3.0, "rule": 0.1, "prot": 10.0, "viol": 1.0, "w_act": 0.0, "w_red": 0.0}
    path = DEFAULT_EXPERIMENT_PATH if config_path is None else config_path
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    chosen = data.get("chosen") or {}
    raw = chosen.get("reward_weights") or {}
    for k, v in raw.items():
        if k in out and v is not None:
            out[k] = float(v)
    return out


def _finite(val: float, name: str) -> float:
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"hạng reward '{name}' không hữu hạn: {val!r}")
    return num


def compute(m: Mapping[str, float], weights: Optional[Mapping[str, float]] = None) -> float:
    """Tính scalar reward r_t.

    - Thiếu hạng bắt buộc trong (M, B, A, R, P, V) -> KeyError (khớp hợp đồng dev).
    - `weights`: có thể truyền dict theo kiểu có dấu (`{"M": 1.0, "B": -2.0, ...}`) HOẶC
      theo kiểu dương từ `config/experiment.yaml` (`{"m": 1.0, "b": 2.0, ..., "w_act": 0.0, "w_red": 0.05}`).
    """
    signed = dict(WEIGHTS)
    w_act = DEFAULT_SHAPING_WEIGHTS["w_act"]
    w_red = DEFAULT_SHAPING_WEIGHTS["w_red"]

    if weights is not None:
        for k, v in weights.items():
            if v is None:
                continue
            fv = _finite(v, f"weights.{k}")
            if k in signed:
                signed[k] = fv
            elif k in _CONFIG_KEY_MAP:
                target_k, sign = _CONFIG_KEY_MAP[k]
                signed[target_k] = sign * abs(fv)
            elif k == "w_act":
                w_act = fv
            elif k == "w_red":
                w_red = fv

    total = 0.0
    for k, w in signed.items():
        total += w * _finite(m[k], k)

    if w_act != 0.0:
        total -= w_act * _finite(m.get("act", 0.0), "act")
    if w_red != 0.0:
        total -= w_red * _finite(m.get("red", 0.0), "red")

    return float(total)
