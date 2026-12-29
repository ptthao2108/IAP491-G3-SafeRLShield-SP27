"""contract/telemetry_adapter.py: telemetry của lab (gateway + probe) -> observation Box(18,) theo SPEC §5. Không cần Docker.

Giá trị kỳ vọng tính bằng công thức của SPEC (min(1, log1p(x)/log1p(MAX))), không gọi lại build_obs.
"""
from math import log1p

import numpy as np
import pytest

from contract.telemetry_adapter import ObservationAdapter
from tests.telemetry_fixture import full_per_ip

C1, C2, A1, A2 = "10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22"
PPS_MAX, CONN_MAX = 10_000.0, 5_000.0


def norm(x, maximum):
    return min(1.0, log1p(x) / log1p(maximum))


def tel(per_ip=None, ok=True, health_ok=1, latency=12.0):
    return {"nft": {"ok": ok},
            "conntrack": {"per_ip": full_per_ip(per_ip)},
            "web": {"health_ok": health_ok, "health_latency_ms": latency}}


def adapter():
    return ObservationAdapter.from_config()


def test_observation_has_the_contract_shape_and_stays_in_zero_one():
    obs = adapter().build(tel({A1: {"tot_pps": 5e6, "syn_pps": 5e6}}, latency=9e6), {})
    assert obs.shape == (18,) and obs.dtype == np.float32 and obs.min() >= 0.0 and obs.max() <= 1.0


def test_pkt_rate_and_new_conn_rate_come_from_each_slots_own_ip_in_slot_order():
    obs = adapter().build(tel({C1: {"tot_pps": 20.0, "syn_pps": 1.0}, A1: {"tot_pps": 1800.0, "syn_pps": 250.0}}), {})
    assert obs[0] == pytest.approx(norm(20.0, PPS_MAX)) and obs[1] == pytest.approx(norm(1.0, CONN_MAX))     # S0 = C1
    assert obs[4] == 0.0 and obs[5] == 0.0                                                                    # S1 = C2
    assert obs[8] == pytest.approx(norm(1800.0, PPS_MAX)) and obs[9] == pytest.approx(norm(250.0, CONN_MAX))  # S2 = A1
    assert obs[12] == 0.0                                                                                     # S3 = A2


def test_threshold_events_count_steps_over_the_threshold_in_the_last_six():
    a = adapter()
    over, under = {A1: {"tot_pps": 1500.0}}, {A1: {"tot_pps": 10.0}}
    seen = [a.build(tel(p), {})[10] for p in [over, over, over, under, under, under, under, under, under]]
    six = 6.0
    assert seen == pytest.approx([1 / six, 2 / six, 3 / six, 3 / six, 3 / six, 3 / six, 2 / six, 1 / six, 0.0])


def test_threshold_is_strictly_greater_and_either_rate_counts():
    a = adapter()
    assert a.build(tel({A1: {"tot_pps": 1000.0, "syn_pps": 100.0}}), {})[10] == 0.0       # đúng ngưỡng chưa tính
    assert a.build(tel({A1: {"tot_pps": 10.0, "syn_pps": 101.0}}), {})[10] == pytest.approx(1 / 6)
    assert a.build(tel({A1: {"tot_pps": 1001.0, "syn_pps": 0.0}}), {})[10] == pytest.approx(2 / 6)


def test_reset_clears_the_event_window():
    a = adapter()
    a.build(tel({A1: {"tot_pps": 1500.0}}), {})
    a.reset()
    assert a.build(tel(), {})[10] == 0.0


@pytest.mark.parametrize("rules,expected", [
    ({}, [0.0, 0.0, 0.0, 0.0]),
    ({A1: {"action": "rate_limit", "target": A1}}, [0.0, 0.0, 0.5, 0.0]),
    ({A1: {"action": "block_ip", "target": A1}}, [0.0, 0.0, 1.0, 0.0]),
    ({"10.10.1.0/24": {"action": "block_subnet", "target": "10.10.1.0/24"}}, [1.0, 1.0, 1.0, 1.0]),
    ({C1: {"action": "rate_limit", "target": C1}, "10.10.1.0/24": {"action": "block_subnet", "target": "10.10.1.0/24"}},
     [1.0, 1.0, 1.0, 1.0]),                                                      # block mạnh hơn rate_limit
])
def test_restrict_state_follows_the_rules_covering_each_slot(rules, expected):
    obs = adapter().build(tel(), rules)
    assert [obs[3], obs[7], obs[11], obs[15]] == expected


def test_isolate_web_rule_does_not_restrict_any_client_slot():
    web = "10.10.2.10"          # rule isolate_web khóa theo IP web, không thuộc slot nào
    obs = adapter().build(tel(), {web: {"action": "isolate_web", "target": web},
                                  A1: {"action": "rate_limit", "target": A1}})
    assert [obs[3], obs[7], obs[11], obs[15]] == [0.0, 0.0, 0.5, 0.0]


def test_unknown_rule_action_is_an_error_not_a_guess():
    with pytest.raises(ValueError, match="action"):
        adapter().build(tel(), {A1: {"action": "quarantine", "target": A1}})


def test_web_features_come_from_the_probe():
    obs = adapter().build(tel(health_ok=1, latency=100.0), {})
    assert obs[16] == 1.0 and obs[17] == pytest.approx(100.0 / 2000.0)
    obs = adapter().build(tel(health_ok=0, latency=5000.0), {})
    assert obs[16] == 0.0 and obs[17] == 1.0


def test_unreadable_counters_reuse_the_previous_step_as_the_spec_says():
    a = adapter()
    first = a.build(tel({A1: {"tot_pps": 1800.0, "syn_pps": 250.0}}), {})
    again = a.build(tel({A1: {"tot_pps": 0.0, "syn_pps": 0.0}}, ok=False), {})        # telemetry báo 0 vì đọc lỗi
    assert again[8] == first[8] and again[9] == first[9]


def test_unreadable_counters_with_no_previous_step_raise_instead_of_inventing_zeros():
    with pytest.raises(ValueError, match="counter"):
        adapter().build(tel(ok=False), {})


def test_slot_missing_from_telemetry_raises():
    t = tel()
    del t["conntrack"]["per_ip"][A2]
    with pytest.raises(ValueError, match=A2):
        adapter().build(t, {})


def test_missing_probe_fields_raise():
    t = tel()
    del t["web"]["health_latency_ms"]
    with pytest.raises(ValueError, match="web"):
        adapter().build(t, {})


def test_constants_come_from_the_experiment_config():
    a = adapter()
    assert (a.pps_max, a.conn_max, a.event_pps, a.event_conn) == (10_000.0, 5_000.0, 1000.0, 100.0)
