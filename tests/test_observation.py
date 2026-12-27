import numpy as np
import pytest

from contract.observation import build_obs, OBSERVATION_DIM

def sample_slots():
    return [
        {"pkt_rate": 100, "new_conn_rate": 10, "threshold_events": 1, "restrict_state": 0.0},
        {"pkt_rate": 200, "new_conn_rate": 20, "threshold_events": 2, "restrict_state": 0.5},
        {"pkt_rate": 300, "new_conn_rate": 30, "threshold_events": 3, "restrict_state": 1.0},
        {"pkt_rate": 400, "new_conn_rate": 40, "threshold_events": 0, "restrict_state": 0.0},
    ]

def test_build_obs_shape_dtype_and_bounds():
    obs = build_obs(sample_slots(), {"http_success_rate": 0.99, "latency_p95": 100})
    assert obs.shape == (18,)
    assert obs.dtype == np.float32
    assert np.all(obs >= 0.0) and np.all(obs <= 1.0)

def test_build_obs_rejects_wrong_slot_count():
    with pytest.raises(ValueError):
        build_obs(sample_slots()[:3], {"http_success_rate": 1.0, "latency_p95": 10})

def test_build_obs_rejects_invalid_restrict_state():
    slots = sample_slots()
    slots[0]["restrict_state"] = 0.25
    with pytest.raises(ValueError):
        build_obs(slots, {"http_success_rate": 1.0, "latency_p95": 10})
