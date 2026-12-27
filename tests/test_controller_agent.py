"""controller/agent.py: một bước của vòng quyết định (telemetry -> policy -> shield -> enforcement) chạy trong controller.
Gateway giả; không cần Docker."""
import json

import pytest

from controller.agent import EpisodeController
from tests.telemetry_fixture import full_per_ip

A1 = "10.10.1.21"
FLOOD = {A1: {"http_pps": 40.0, "http_conns": 20}}          # StaticRulesPolicy -> rate_limit A1
PROBE = {"health_ok": 1, "health_latency_ms": 12.5}


class FakeGateway:
    def __init__(self, per_ip=None):
        self.per_ip = per_ip or {}
        self.enforced = []
        self.registry = {}
        self.telemetry_error = None

    def telemetry(self):
        if self.telemetry_error:
            raise RuntimeError(self.telemetry_error)
        return {"timestamp": 1.0, "collect_ms": 1.0,
                "nft": {"ok": True, "total_pps": 0.0, "syn_pps": 0.0, "http_pps": 0.0},
                "conntrack": {"total": 0, "syn_half_open": 0, "per_ip": full_per_ip(self.per_ip)},
                "web": {"health_ok": 0, "health_latency_ms": 0.0, "rps_10s": 3.0}}

    def state(self):
        return {"active_rules": self.registry}

    def ruleset(self):
        return {"nftables": [{"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                                        "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}]}

    def enforce(self, action, target="", ttl=30, rate=None, burst=10):
        self.enforced.append({"action": action, "target": target, "ttl": ttl, "rate": rate})
        return {"ok": True, "action": action, "target": target, "ttl": ttl, "enforce_ms": 2.0}


def make(gw, policy="static_rules", shield=True, **kw):
    return EpisodeController(gw, policy_name=policy, use_shield=shield, rate_limit_pps=150, **kw)


def test_shield_step_returns_a_json_safe_record_with_the_three_ids(tmp_path):
    gw = FakeGateway(FLOOD)
    ctl = make(gw)
    rec = ctl.step(1, PROBE, attack_active=True)
    json.dumps(rec)                                                        # đi qua kênh JSON được
    assert rec["verdict"] == "ALLOW" and rec["reason"] == "RC-000"
    assert rec["proposal"]["action"] == "rate_limit" and rec["done"]["action"] == "rate_limit"
    assert rec["mitigation"] is True and rec["active_rules_count"] == 0
    assert gw.enforced == [{"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150}]
    d = rec["decision_record"]
    assert (d["step"], d["proposal_id"], d["final_id"], d["executed_id"]) == (1, 7, 7, 7)
    assert rec["snapshot_ms"] >= 0 and rec["shield_ms"] >= 0


def test_shield_step_reports_both_enforce_times():
    gw = FakeGateway(FLOOD)
    ctl = make(gw)
    rec = ctl.step(1, PROBE, attack_active=True)
    assert rec["enf_ms"] == 2.0                                            # số gateway báo, như đường không shield
    assert rec["enf_wall_ms"] == round(ctl.enforcement.last_apply_ms, 2) and rec["enf_wall_ms"] != 2.0


def test_step_without_a_gateway_command_reports_zero_for_both():
    for shield in (True, False):
        rec = make(FakeGateway(), policy="no_defense", shield=shield).step(1, PROBE, attack_active=False)
        assert (rec["enf_ms"], rec["enf_wall_ms"]) == (0.0, 0.0)


def test_probe_result_is_merged_into_telemetry_web_section():
    rec = make(FakeGateway()).step(1, PROBE, attack_active=False)
    assert rec["tel"]["web"]["health_ok"] == 1 and rec["tel"]["web"]["health_latency_ms"] == 12.5
    assert rec["tel"]["web"]["rps_10s"] == 3.0                             # phần gateway báo vẫn còn


def test_without_shield_the_policy_command_goes_straight_to_the_gateway():
    gw = FakeGateway(FLOOD)
    rec = make(gw, shield=False).step(1, PROBE, attack_active=True)
    assert (rec["verdict"], rec["reason"], rec["shield_ms"], rec["snapshot_ms"]) == ("BYPASS", "NO_SHIELD", 0.0, 0.0)
    assert rec["decision_record"] is None and rec["mitigation"] is True
    assert gw.enforced == [{"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150}]
    assert rec["enf_ms"] == 2.0                                            # số gateway tự báo (đường không shield)
    assert rec["enf_wall_ms"] >= 0.0 and rec["enf_wall_ms"] != 2.0      # số đo phía gọi, cột riêng


def test_no_op_proposal_sends_nothing_and_is_not_a_mitigation():
    gw = FakeGateway()
    rec = make(gw, policy="no_defense").step(1, PROBE, attack_active=False)
    assert gw.enforced == [] and rec["mitigation"] is False and rec["done"]["action"] == "no_op"


def test_unmappable_proposal_is_denied_not_guessed():
    gw = FakeGateway({"10.10.1.99": {"http_pps": 40.0, "http_conns": 20}})
    rec = make(gw).step(1, PROBE, attack_active=True)
    assert rec["verdict"] == "DENY" and rec["reason"] == "RC-901" and gw.enforced == []


def test_gateway_telemetry_failure_propagates_so_the_episode_aborts():
    gw = FakeGateway()
    gw.telemetry_error = "timeout"
    with pytest.raises(RuntimeError, match="timeout"):
        make(gw).step(1, PROBE, attack_active=False)


def test_unknown_policy_is_rejected_at_construction():
    with pytest.raises(ValueError, match="Unknown policy"):
        make(FakeGateway(), policy="nope")


def test_unreadable_ruleset_denies_fail_closed():
    gw = FakeGateway(FLOOD)

    def broken():
        raise RuntimeError("nft lỗi")
    gw.ruleset = broken
    rec = make(gw).step(1, PROBE, attack_active=True)
    assert rec["verdict"] == "DENY" and "RC-402" in rec["decision_record"]["reason_codes"] and gw.enforced == []


@pytest.mark.parametrize("shield", [True, False])
def test_gateway_state_error_stops_the_step_instead_of_reading_as_no_rules(shield):
    gw = FakeGateway(FLOOD)
    gw.state = lambda: {"error": "nft lỗi"}           # HttpGatewayClient trả thân lỗi 4xx/5xx như dữ liệu
    with pytest.raises(RuntimeError, match="state"):
        make(gw, shield=shield).step(1, PROBE, True)
    assert gw.enforced == []


@pytest.mark.parametrize("shield", [True, False])
def test_step_record_carries_the_observation_built_before_the_action(shield):
    gw = FakeGateway({A1: {"tot_pps": 1800.0, "syn_pps": 250.0, "http_pps": 40.0, "http_conns": 20}})
    gw.registry = {A1: {"action": "rate_limit", "target": A1}}
    rec = make(gw, shield=shield).step(1, PROBE, True)
    obs = rec["obs"]
    assert len(obs) == 18 and all(isinstance(x, float) and 0.0 <= x <= 1.0 for x in obs)
    assert obs[8] > 0.5 and obs[10] == pytest.approx(1 / 6) and obs[11] == 0.5      # S2 = A1: tải cao, 1 bước vượt ngưỡng, đang rate_limit
    assert obs[16] == 1.0 and obs[17] == pytest.approx(12.5 / 2000.0)               # probe
    json.dumps(rec)


def test_window_of_threshold_events_runs_across_the_steps_of_one_episode():
    gw = FakeGateway({A1: {"tot_pps": 1800.0}})
    ctl = make(gw, shield=False)
    assert [ctl.step(n, PROBE, True)["obs"][10] for n in (1, 2, 3)] == pytest.approx([1 / 6, 2 / 6, 3 / 6])


@pytest.mark.parametrize("shield", [True, False])
def test_step_without_a_usable_observation_stops_before_any_action(shield):
    gw = FakeGateway(FLOOD)
    original = gw.telemetry

    def without_a2():
        t = original()
        del t["conntrack"]["per_ip"]["10.10.1.22"]
        return t
    gw.telemetry = without_a2
    with pytest.raises(ValueError, match="10.10.1.22"):
        make(gw, shield=shield).step(1, PROBE, True)
    assert gw.enforced == []
