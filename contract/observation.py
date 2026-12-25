"""Observation contract for SafeRL-Shield v3.2.

Vector layout (18,):
    [S0: pkt_rate, new_conn_rate, threshold_events, restrict_state,
     S1: pkt_rate, new_conn_rate, threshold_events, restrict_state,
     S2: pkt_rate, new_conn_rate, threshold_events, restrict_state,
     S3: pkt_rate, new_conn_rate, threshold_events, restrict_state,
     web: http_success_rate, latency_p95]

Input rates are raw counts/rates. The output is normalized to float32 [0, 1].
This module intentionally does not add the optional 19th http_req_rate field.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from math import log1p
from typing import Any

import numpy as np

OBSERVATION_DIM = 18
SLOT_COUNT = 4
WINDOW_K = 6
DEFAULT_PPS_MAX = 10_000.0
DEFAULT_CONN_MAX = 5_000.0
DEFAULT_LATENCY_MAX_MS = 2_000.0

OBSERVATION_ORDER = (
    "S0.pkt_rate", "S0.new_conn_rate", "S0.threshold_events", "S0.restrict_state",
    "S1.pkt_rate", "S1.new_conn_rate", "S1.threshold_events", "S1.restrict_state",
    "S2.pkt_rate", "S2.new_conn_rate", "S2.threshold_events", "S2.restrict_state",
    "S3.pkt_rate", "S3.new_conn_rate", "S3.threshold_events", "S3.restrict_state",
    "web.http_success_rate", "web.latency_p95",
)

def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} must be a mapping")
    return value

def _finite_nonnegative(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite non-negative number") from exc
    if not np.isfinite(number) or number < 0:
        raise ValueError(f"{name} must be a finite non-negative number")
    return number

def _rate(value: Any, maximum: float, name: str) -> float:
    raw = _finite_nonnegative(value, name)
    return float(min(1.0, log1p(raw) / log1p(maximum)))

def build_obs(
    slots: Sequence[Mapping[str, Any]],
    web: Mapping[str, Any],
    *,
    pps_max: float = DEFAULT_PPS_MAX,
    conn_max: float = DEFAULT_CONN_MAX,
    window_k: int = WINDOW_K,
    latency_max_ms: float = DEFAULT_LATENCY_MAX_MS,
) -> np.ndarray:
    """Build the 18-dimensional normalized observation vector.

    `slots` must contain exactly four mappings in fixed order S0, S1, S2, S3.
    Each slot mapping requires:
      - pkt_rate: raw packets per second
      - new_conn_rate: raw new connections per second
      - threshold_events: integer-like count in [0, window_k]
      - restrict_state: exactly 0.0 (none), 0.5 (rate-limit), or 1.0 (block)

    `web` requires:
      - http_success_rate: value in [0, 1]
      - latency_p95: raw p95 latency in milliseconds

    Missing/invalid telemetry raises ValueError rather than silently inventing
    values. Handling missing counter samples belongs to the telemetry adapter.
    """
    if len(slots) != SLOT_COUNT:
        raise ValueError(f"slots must contain exactly {SLOT_COUNT} entries (S0..S3)")
    for name, value in (
        ("pps_max", pps_max),
        ("conn_max", conn_max),
        ("latency_max_ms", latency_max_ms),
    ):
        if _finite_nonnegative(value, name) <= 0:
            raise ValueError(f"{name} must be greater than zero")
    if not isinstance(window_k, int) or window_k <= 0:
        raise ValueError("window_k must be a positive integer")

    values: list[float] = []
    for index, raw_slot in enumerate(slots):
        slot = _require_mapping(raw_slot, f"slots[{index}]")
        for required in ("pkt_rate", "new_conn_rate", "threshold_events", "restrict_state"):
            if required not in slot:
                raise ValueError(f"slots[{index}] missing required field: {required}")

        pkt = _rate(slot["pkt_rate"], float(pps_max), f"slots[{index}].pkt_rate")
        conn = _rate(slot["new_conn_rate"], float(conn_max), f"slots[{index}].new_conn_rate")
        events = _finite_nonnegative(slot["threshold_events"], f"slots[{index}].threshold_events")
        if events > window_k or not events.is_integer():
            raise ValueError(f"slots[{index}].threshold_events must be an integer in [0, {window_k}]")
        restrict = float(slot["restrict_state"])
        if restrict not in (0.0, 0.5, 1.0):
            raise ValueError(f"slots[{index}].restrict_state must be 0.0, 0.5, or 1.0")
        values.extend((pkt, conn, events / window_k, restrict))

    web_data = _require_mapping(web, "web")
    if "http_success_rate" not in web_data or "latency_p95" not in web_data:
        raise ValueError("web requires http_success_rate and latency_p95")
    success = float(web_data["http_success_rate"])
    if not np.isfinite(success) or not 0.0 <= success <= 1.0:
        raise ValueError("web.http_success_rate must be in [0, 1]")
    latency = _finite_nonnegative(web_data["latency_p95"], "web.latency_p95")
    values.extend((success, min(1.0, latency / float(latency_max_ms))))

    obs = np.asarray(values, dtype=np.float32)
    if obs.shape != (OBSERVATION_DIM,):
        raise RuntimeError(f"internal contract error: expected {(OBSERVATION_DIM,)}, got {obs.shape}")
    return obs

def make_observation_space():
    """Return the Gymnasium-compatible Box space for this contract."""
    try:
        from gymnasium.spaces import Box
    except ImportError as exc:
        raise ImportError("Gymnasium is required to create the observation space") from exc
    return Box(low=0.0, high=1.0, shape=(OBSERVATION_DIM,), dtype=np.float32)
