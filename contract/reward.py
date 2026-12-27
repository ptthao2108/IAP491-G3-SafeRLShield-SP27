"""Reward (docs/SPEC.md §10): r = m*M - b*B - a*A - rule*R - prot*P - viol*V.
SPEC cho công thức và trọng số; cách tính từng thành phần do bên gọi (sim/env.py) quyết định."""

WEIGHTS = {"M": 1.0, "B": -2.0, "A": -3.0, "R": -0.1, "P": -10.0, "V": -1.0}


def compute(m: dict) -> float:
    return float(sum(w * m[k] for k, w in WEIGHTS.items()))
