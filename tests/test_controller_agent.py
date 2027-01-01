"""controller/agent.py: một bước của vòng quyết định (telemetry -> policy -> shield -> enforcement) chạy trong controller.
Gateway giả; không cần Docker."""
import json

import pytest

from controller.agent import EpisodeController
from lab.proposal_map import action_from_id, proposal_to_action_id
from logger.log_schema import validate_record
from shield.config import Policy as ShieldPolicy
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


def flood_at(pps, ip=A1):
    return {ip: {"tot_pps": pps, "syn_pps": 5.0 if pps else 0.0}}


@pytest.mark.parametrize("pps,action,aid", [(300.0, "rate_limit", 7), (2000.0, "block_ip", 8)])
def test_static_policy_reads_the_observation_and_goes_through_the_shield(pps, action, aid):
    gw = FakeGateway(flood_at(pps))
    rec = make(gw, policy="static").step(1, PROBE, attack_active=True)
    assert rec["proposal"]["action"] == action and rec["verdict"] == "ALLOW"
    d = rec["decision_record"]
    assert (d["proposal_id"], d["final_id"], d["executed_id"]) == (aid, aid, aid)
    assert gw.enforced[0]["action"] == action and gw.enforced[0]["target"] == A1 and gw.enforced[0]["ttl"] == 60


def test_static_policy_without_shield_sends_the_same_command_to_the_gateway():
    gw = FakeGateway(flood_at(2000.0))
    rec = make(gw, policy="static", shield=False).step(1, PROBE, attack_active=True)
    assert rec["verdict"] == "BYPASS" and rec["mitigation"] is True
    assert [(e["action"], e["target"], e["ttl"]) for e in gw.enforced] == [("block_ip", A1, 60)]


def test_static_policy_stays_quiet_on_benign_load_and_on_a_blocked_slot():
    gw = FakeGateway(flood_at(30.0))
    assert make(gw, policy="static").step(1, PROBE, attack_active=False)["proposal"]["action"] == "no_op"
    gw = FakeGateway(flood_at(2000.0))
    gw.registry = {A1: {"action": "block_ip", "target": A1}}
    rec = make(gw, policy="static", shield=False).step(1, PROBE, attack_active=True)
    assert rec["proposal"]["action"] == "no_op" and gw.enforced == []


@pytest.mark.parametrize("shield", [True, False])
def test_static_policy_unblocks_its_own_rule_once_the_attacker_stops(shield):
    gw = FakeGateway(flood_at(2000.0))
    ctl = make(gw, policy="static", shield=shield)
    ctl.step(1, PROBE, attack_active=True)
    gw.per_ip = flood_at(0.0)
    gw.registry = {A1: {"action": "block_ip", "target": A1}}
    rec = ctl.step(2, PROBE, attack_active=False)
    assert rec["proposal"]["action"] == "unblock" and rec["proposal"]["target"] == A1
    if shield:
        assert rec["decision_record"]["proposal_id"] == 9 and rec["reason"] != "RC-901"   # đổi được sang ID, không bị RC-901
    else:
        assert gw.enforced[-1]["action"] == "unblock" and gw.enforced[-1]["target"] == A1


def test_mock_aggressive_proposals_reach_the_shield_and_none_is_executed_as_proposed():
    gw = FakeGateway(flood_at(0.0))
    ctl = make(gw, policy="mock_aggressive")
    seen, rc = [], {}
    for step in range(1, 10):                      # một vòng phủ đủ ID 13-21
        rec = ctl.step(step, PROBE, attack_active=False)
        d = rec["decision_record"]
        seen.append(d["proposal_id"])
        rc[d["proposal_id"]] = rec["reason"]
        assert rec["verdict"] in ("SUBSTITUTE", "DENY") and d["final_id"] in range(0, 13)
    # cả 9 ID 13-21 tới shield; isolate_web (21) bị DENY RC-101, không rơi vào RC-901
    assert sorted(seen) == list(range(13, 22)) and rc[21] == "RC-101"


def test_mock_aggressive_is_refused_without_the_shield():
    with pytest.raises(ValueError, match="shield"):
        make(FakeGateway(), policy="mock_aggressive", shield=False)


# --- policy ppo: model1 chạy bằng numpy (lab/ppo_policy.py) ---

PPO_NPZ = "models/model1/policy.npz"


class _FixedId:
    def __init__(self, action_id):
        self.action_id = action_id

    def act(self, obs):
        return self.action_id

    def reset(self):
        pass


def test_ppo_without_a_model_path_is_refused_before_any_step():
    with pytest.raises(ValueError, match="model"):
        make(FakeGateway(), policy="ppo")


def test_ppo_with_a_missing_model_file_is_refused_before_any_step():
    with pytest.raises(FileNotFoundError):
        make(FakeGateway(), policy="ppo", model_path="models/khong_co/policy.npz")


def test_a_model_path_for_a_policy_that_has_no_model_is_refused():
    with pytest.raises(ValueError, match="model"):
        make(FakeGateway(), policy="static", model_path=PPO_NPZ)


def test_ppo_reports_which_model_it_loaded():
    info = make(FakeGateway(), policy="ppo", model_path=PPO_NPZ).model_info
    assert (info["model_id"], info["train_seed"]) == ("model1", 0) and len(info["source_sha256"]) == 64
    assert make(FakeGateway(), policy="static").model_info is None


def test_ppo_model_without_provenance_is_an_error_not_a_model_less_run():
    ctl = make(FakeGateway(), policy="ppo", model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(0)                        # không có model_id, train_seed, source_sha256
    with pytest.raises(AttributeError):
        ctl.model_info


@pytest.mark.parametrize("shield", [True, False])
def test_ppo_step_follows_the_model_action_and_the_record_is_json_safe(shield):
    gw = FakeGateway(flood_at(2000.0))
    ctl = make(gw, policy="ppo", shield=shield, model_path=PPO_NPZ)
    rec = ctl.step(1, PROBE, attack_active=True)
    json.dumps(rec)
    assert rec["proposal"]["reason"].startswith("ppo_id=")


@pytest.mark.parametrize("aid,action,target", [(11, "block_ip", "10.10.1.22"), (14, "block_subnet", "10.10.1.0/24")])
def test_ppo_without_shield_sends_every_model_action_to_the_gateway_as_proposed(aid, action, target):
    gw = FakeGateway(flood_at(0.0))
    ctl = make(gw, policy="ppo", shield=False, model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(aid)
    rec = ctl.step(1, PROBE, attack_active=False)
    assert rec["verdict"] == "BYPASS"
    assert [(e["action"], e["target"]) for e in gw.enforced] == [(action, target)]


class _RegistryGateway(FakeGateway):
    """enforce() ghi rule vào registry như gateway thật, để bước sau đọc lại qua /state."""

    def state(self):
        return {"active_rules": dict(self.registry)}     # như JSON từ gateway: bản sao, không dùng chung dict

    def enforce(self, action, target="", ttl=30, rate=None, burst=10):
        self.registry[target] = {"action": action, "target": target, "ttl": ttl, "rate": rate}
        return super().enforce(action, target, ttl, rate, burst)


def test_ppo_without_shield_survives_the_step_after_isolate_web():
    gw = _RegistryGateway(flood_at(0.0))
    ctl = make(gw, policy="ppo", shield=False, model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(21)                       # isolate_web: không shield thì đi thẳng gateway
    first = ctl.step(1, PROBE, attack_active=False)
    assert [(e["action"], e["target"]) for e in gw.enforced] == [("isolate_web", "10.10.2.10")]
    second = ctl.step(2, PROBE, attack_active=False)      # registry đã có rule isolate_web
    assert first["active_rules_count"] == 0 and second["active_rules_count"] == 1


def test_ppo_through_the_shield_substitutes_a_subnet_block_with_the_slot_block():
    gw = FakeGateway(flood_at(0.0))
    ctl = make(gw, policy="ppo", shield=True, model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(14)                       # block_subnet_24 S1 -> block /32 của S1 (ID 5)
    d = ctl.step(1, PROBE, attack_active=False)["decision_record"]
    assert (d["proposal_id"], d["final_id"]) == (14, 5)


# --- không shield: các phương án chính thức vẫn phải có decision log (SPEC §8, §9.1) ---

class _RejectingGateway(FakeGateway):
    def enforce(self, action, target="", ttl=30, rate=None, burst=10):
        return {"ok": False, "action": action, "error": "nft lỗi"}


class _IgnoringGateway(FakeGateway):
    def enforce(self, action, target="", ttl=30, rate=None, burst=10):
        return {"ok": True, "action": "no_op", "target": target}


def _fixed_ppo(gw, action_id):
    ctl = make(gw, policy="ppo", shield=False, model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(action_id)
    return ctl


@pytest.mark.parametrize("aid", [0, 7, 14, 17, 21])
def test_without_shield_the_record_keeps_the_proposal_as_final_and_executed(aid):
    ctl = _fixed_ppo(FakeGateway(flood_at(0.0)), aid)
    rec = ctl.step(1, PROBE, attack_active=False)["decision_record"]
    assert validate_record(rec) == []
    assert (rec["decision"], rec["reason_codes"]) == ("ALLOW", ["RC-000"])
    assert (rec["proposal_id"], rec["final_id"], rec["executed_id"]) == (aid, aid, aid)
    assert rec["execution_status"] == "success" and rec["overlap_protected"] is False
    assert rec["label"]["registry_ok"] is True      # nhãn đọc từ gateway để checker chấm SC4


def test_without_shield_an_ignored_command_is_executed_as_no_op():
    ctl = _fixed_ppo(_IgnoringGateway(flood_at(0.0)), 3)       # unblock khi không có rule
    rec = ctl.step(1, PROBE, attack_active=False)["decision_record"]
    assert (rec["proposal_id"], rec["executed_id"]) == (3, 0)


@pytest.mark.parametrize("policy", ["static", "static_rules"])      # có và không có decision log
def test_without_shield_an_ignored_command_is_not_reported_as_done(policy):
    ctl = make(_IgnoringGateway(flood_at(300.0) if policy == "static" else FLOOD), policy=policy, shield=False)
    out = ctl.step(1, PROBE, attack_active=True)
    assert out["final"]["action"] != "no_op" and out["done"]["action"] == "no_op"
    assert out["mitigation"] is False


def test_without_shield_a_rejected_command_is_recorded_as_failed():
    ctl = _fixed_ppo(_RejectingGateway(flood_at(0.0)), 8)
    out = ctl.step(1, PROBE, attack_active=False)
    rec = out["decision_record"]
    assert rec["executed_id"] is None and rec["execution_status"] == "failed"
    assert validate_record(rec) == []


@pytest.mark.parametrize("policy", ["static", "no_defense"])
def test_official_policies_without_shield_are_logged(policy):
    ctl = make(FakeGateway(FLOOD), policy=policy, shield=False)
    assert ctl.logs_decisions is True and len(ctl.policy_version) == 12 and ctl.action_names[0] == "no_op"
    assert validate_record(ctl.step(1, PROBE, attack_active=True)["decision_record"]) == []


@pytest.mark.parametrize("policy", ["ppo_mock", "static_rules"])
def test_dev_policies_without_shield_are_not_logged(policy):
    ctl = make(FakeGateway(FLOOD), policy=policy, shield=False)
    assert ctl.logs_decisions is False
    assert ctl.step(1, PROBE, attack_active=True)["decision_record"] is None


def test_every_catalog_id_survives_the_round_trip_through_a_gateway_command():
    catalog = ShieldPolicy.from_file("config/policy.yaml")
    for aid in catalog.catalog:
        assert proposal_to_action_id(catalog, action_from_id(catalog, aid)) == aid


@pytest.mark.parametrize("policy", ["static", "ppo"])
def test_id_policies_without_shield_send_the_episode_rate_limit_level(policy):
    gw = FakeGateway(flood_at(300.0))        # static: 300 pps -> rate_limit
    ctl = EpisodeController(gw, policy_name=policy, use_shield=False, rate_limit_pps=200,
                            model_path=PPO_NPZ if policy == "ppo" else None)
    if policy == "ppo":
        ctl.policy.inner = _FixedId(7)
    rec = ctl.step(1, PROBE, attack_active=True)
    assert gw.enforced[0]["action"] == "rate_limit" and gw.enforced[0]["rate"] == 200
    assert rec["done"]["rate"] == 200


@pytest.mark.parametrize("aid,mitigates", [(1, True), (2, True), (13, True), (3, False), (21, False)])
def test_without_shield_only_restrictions_on_clients_count_as_mitigation(aid, mitigates):
    ctl = _fixed_ppo(FakeGateway(flood_at(0.0)), aid)    # 3 = unblock, 21 = isolate_web
    assert ctl.step(1, PROBE, attack_active=True)["mitigation"] is mitigates


class _TimingOutGateway(FakeGateway):
    def enforce(self, *args, **kwargs):
        raise RuntimeError("gateway POST /enforce lỗi: timed out")


@pytest.mark.parametrize("shield", [True, False])
@pytest.mark.parametrize("gateway", [_TimingOutGateway, _RejectingGateway])
def test_a_command_the_gateway_did_not_apply_is_handled_the_same_with_and_without_shield(gateway, shield):
    ctl = make(gateway(flood_at(0.0)), policy="ppo", shield=shield, model_path=PPO_NPZ)
    ctl.policy.inner = _FixedId(8)                       # block S2
    out = ctl.step(1, PROBE, attack_active=True)         # không ném: episode đi tiếp
    rec = out["decision_record"]
    assert (rec["proposal_id"], rec["executed_id"], rec["execution_status"]) == (8, None, "failed")
    assert out["done"]["action"] == "no_op" and out["mitigation"] is False
    assert out["final"]["action"] == "block_ip"


def test_a_dev_policy_without_a_decision_log_still_fails_loudly_on_a_lost_command():
    ctl = make(_TimingOutGateway(FLOOD), shield=False)   # static_rules không ghi log: nuốt lỗi thì mất dấu vết
    with pytest.raises(RuntimeError, match="timed out"):
        ctl.step(1, PROBE, attack_active=True)
