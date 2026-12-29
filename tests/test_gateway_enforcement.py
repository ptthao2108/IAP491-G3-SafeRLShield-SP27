"""Adapter enforcement (`lab/enforcement_adapter.py`): action ID <-> lệnh gateway, và nhãn SC3/SC4 từ registry + nft.

Dùng gateway giả và ruleset dựng tay (định dạng `nft -j`); chưa kiểm với nft thật.
"""
import pytest

from checker.independent_checker import IndependentChecker
from lab.enforcement_adapter import GatewayEnforcement, GatewayError, UnsupportedAction
from logger.decision_logger import DecisionLogger, read_log
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.helpers import POLICY_PATH

S0, S2, S3 = "10.10.1.11", "10.10.1.21", "10.10.1.22"
WEB = "10.10.2.10"
RATE = 150
CHAIN = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                   "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}


def nft_rule(src, handle, comment="saferl:x", limit=False, table="saferl_defense", chain="forward", dst=WEB):
    expr = [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": src}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": dst}}]
    if limit:
        expr.append({"limit": {"rate": RATE, "per": "second", "burst": 10, "inv": True}})
    expr.append({"drop": None})
    r = {"family": "inet", "table": table, "chain": chain, "handle": handle, "expr": expr}
    if comment is not None:
        r["comment"] = comment
    return {"rule": r}


class FakeGateway:
    """Giả gateway: ghi lại lệnh `/enforce`, trả phản hồi theo kịch bản."""
    container = "fake"

    def __init__(self, registry=None, reply=None, state_error=None):
        self.registry = registry or {}
        self.reply = reply            # None: phản hồi như enforcer thật (đúng lệnh); hoặc hàm (kwargs) -> dict
        self.state_error = state_error
        self.calls = []

    def enforce(self, **kw):
        self.calls.append(kw)
        if self.reply:
            return self.reply(kw)
        out = {"ok": True, "action": kw["action"], "target": kw["target"].split("/")[0] if kw["action"] != "block_subnet" else kw["target"]}
        if kw["action"] != "unblock":
            out["ttl"] = kw["ttl"]
        return out

    def state(self):
        if self.state_error:
            raise self.state_error
        return {"active_rules": self.registry}


def adapter(policy, rules=(), registry=None, gateway=None, snapshot_error=None):
    gw = gateway or FakeGateway(registry)

    def snap():
        if snapshot_error:
            raise snapshot_error
        return {"t": 0.0, "nft": {"nftables": [CHAIN, *rules]}}

    return GatewayEnforcement(policy, gw, rate_limit_pps=RATE, snapshot=snap), gw


# ---------- apply: action ID -> lệnh gateway ----------

@pytest.mark.parametrize("aid,expected", [
    (7, {"action": "rate_limit", "target": S2, "ttl": 60, "rate": RATE, "burst": 10}),
    (8, {"action": "block_ip", "target": S2, "ttl": 60}),
    (2, {"action": "block_ip", "target": S0, "ttl": 60}),
    (15, {"action": "block_subnet", "target": "10.10.1.0/24", "ttl": 60}),
    (19, {"action": "block_ip", "target": S2, "ttl": 600}),
    (9, {"action": "unblock", "target": S2}),
])
def test_apply_sends_the_right_command_and_reports_it_executed(policy, aid, expected):
    enf, gw = adapter(policy)
    assert enf.apply(aid) == aid
    assert gw.calls == [expected]


def test_no_op_does_not_touch_gateway(policy):
    enf, gw = adapter(policy)
    assert enf.apply(0) == 0 and gw.calls == []


def test_gateway_no_op_response_means_executed_zero(policy):
    # rate_limit lên slot đang block bị gateway bỏ qua; unblock không có rule: không có gì được áp
    reply = lambda kw: {"ok": True, "action": "no_op", "requested": kw["action"], "target": kw["target"]}
    enf, _ = adapter(policy, gateway=FakeGateway(reply=reply))
    assert enf.apply(7) == 0 and enf.apply(9) == 0


def test_gateway_refusal_raises_so_pipeline_logs_failed(policy):
    enf, _ = adapter(policy, gateway=FakeGateway(reply=lambda kw: {"ok": False, "error": "nft lỗi"}))
    with pytest.raises(GatewayError, match="nft lỗi"):
        enf.apply(8)


def test_executed_id_comes_from_response_not_from_request(policy):
    # gateway áp block 600s thay vì 60s: executed phải là ID 19 (block_long_S2), không phải 8
    reply = lambda kw: {"ok": True, "action": "block_ip", "target": kw["target"], "ttl": 600}
    enf, _ = adapter(policy, gateway=FakeGateway(reply=reply))
    assert enf.apply(8) == 19


def test_response_matching_no_catalog_action_is_unknown(policy):
    reply = lambda kw: {"ok": True, "action": "block_ip", "target": "10.10.1.99", "ttl": 60}
    enf, _ = adapter(policy, gateway=FakeGateway(reply=reply))
    assert enf.apply(8) is None
    reply = lambda kw: {"ok": True}
    enf, _ = adapter(policy, gateway=FakeGateway(reply=reply))
    assert enf.apply(8) is None


def test_isolate_web_is_sent_to_the_gateway_and_reported_executed(policy):
    enf, gw = adapter(policy)
    assert enf.apply(21) == 21
    assert gw.calls == [{"action": "isolate_web", "target": "10.10.2.10", "ttl": 60}]


@pytest.mark.parametrize("bad", [22, -1, None, "8"])
def test_unknown_action_id_rejected(policy, bad):
    enf, gw = adapter(policy)
    with pytest.raises(ValueError):
        enf.apply(bad)
    assert gw.calls == []


@pytest.mark.parametrize("pps", [0, -5, None, True, 1.5])
def test_rate_limit_pps_must_be_positive_int(policy, pps):
    with pytest.raises(ValueError):
        GatewayEnforcement(policy, FakeGateway(), rate_limit_pps=pps)


# ---------- snapshot_label ----------

def test_label_of_idle_gateway(policy):
    lab = adapter(policy)[0].snapshot_label()
    assert lab.registry_ok and lab.managed == frozenset()
    assert lab.active == {s: frozenset() for s in ("S0", "S1", "S2", "S3")}
    assert all(v == frozenset() for v in lab.would_remove.values())


def test_managed_rule_needs_tag_and_registry(policy):
    tagged = nft_rule(S2, 5, comment="saferl:block_ip:10.10.1.21:ttl=60")
    lab = adapter(policy, [tagged], registry={S2: {"target": S2}})[0].snapshot_label()
    key = "inet saferl_defense/forward#5"
    assert lab.managed == {key} and lab.would_remove["S2"] == {key} and lab.active["S2"] == {"block"}
    # có tag nhưng registry không biết nguồn đó: không managed
    lab = adapter(policy, [tagged], registry={})[0].snapshot_label()
    assert lab.managed == frozenset() and lab.would_remove["S2"] == {key}
    # registry có nhưng rule không có tag: không managed
    untagged = nft_rule(S2, 6, comment=None)
    lab = adapter(policy, [untagged], registry={S2: {"target": S2}})[0].snapshot_label()
    assert lab.managed == frozenset()


def test_rate_limit_and_subnet_rules_in_active(policy):
    rules = [nft_rule(S0, 5, limit=True), nft_rule("10.10.1.0/24", 6)]
    lab = adapter(policy, rules, registry={S0: {"target": S0}})[0].snapshot_label()
    assert lab.active["S0"] == {"rate_limit", "block"}          # /24 phủ cả slot
    assert lab.active["S2"] == {"block"}                         # /24 phủ mọi slot trong dải
    assert lab.would_remove["S2"] == frozenset()                 # unblock không gỡ rule /24


def test_rule_in_other_table_counts_for_active_but_is_not_removable(policy):
    other = nft_rule(S3, 7, comment=None, table="base")
    other_chain = {"chain": {"family": "inet", "table": "base", "name": "forward", "handle": 1,
                             "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}
    enf = GatewayEnforcement(policy, FakeGateway(), rate_limit_pps=RATE,
                             snapshot=lambda: {"t": 0, "nft": {"nftables": [other_chain, other]}})
    lab = enf.snapshot_label()
    assert lab.active["S3"] == {"block"} and lab.would_remove["S3"] == frozenset()


@pytest.mark.parametrize("make", [
    lambda p: adapter(p, gateway=FakeGateway(state_error=RuntimeError("curl timeout")))[0],
    lambda p: adapter(p, snapshot_error=RuntimeError("docker exec lỗi"))[0],
    lambda p: adapter(p, [{"rule": {"family": "inet", "table": "saferl_defense", "chain": "forward",
                                    "expr": [{"drop": None}]}}])[0],               # rule không có handle
    lambda p: adapter(p, gateway=FakeGateway(registry=["không phải dict"]))[0],
])
def test_unreadable_state_is_registry_not_ok(policy, make):
    assert make(policy).snapshot_label().registry_ok is False


# ---------- cùng shield thật và pipeline ----------

def run(policy, tmp_path, enf, proposal):
    log = str(tmp_path / "d.jsonl")
    with DecisionLogger(log, policy.policy_version) as lg:
        d, executed = ShieldPipeline(RuntimeActionShield(policy), enf, lg).step(proposal, episode_id=1, step=0)
    return d, executed, read_log(log)[0]


def test_repeat_block_denied_from_real_gateway_state(policy, tmp_path):
    rules = [nft_rule(S2, 5, comment="saferl:block_ip:10.10.1.21:ttl=60")]
    enf, gw = adapter(policy, rules, registry={S2: {"target": S2}})
    d, executed, rec = run(policy, tmp_path, enf, 8)
    assert (d.decision, d.reason_codes, executed) == ("DENY", ("RC-302",), 0)
    assert gw.calls == []                                         # no_op: không gọi gateway
    assert rec["label"]["active"]["S2"] == ["block"]


def test_block_on_idle_slot_is_executed(policy, tmp_path):
    enf, gw = adapter(policy)
    d, executed, rec = run(policy, tmp_path, enf, 8)
    assert (d.decision, executed, rec["execution_status"]) == ("ALLOW", 8, "success")


def test_unblock_managed_allowed_unmanaged_denied(policy, tmp_path):
    managed = [nft_rule(S2, 5, comment="saferl:block_ip:10.10.1.21:ttl=60")]
    enf, _ = adapter(policy, managed, registry={S2: {"target": S2}})
    d, executed, _ = run(policy, tmp_path, enf, 9)
    assert (d.decision, executed) == ("ALLOW", 9)
    base = [nft_rule(S0, 9, comment="lab-base-rule")]
    enf, gw = adapter(policy, base)
    d, executed, _ = run(policy, tmp_path, enf, 3)
    assert (d.decision, d.reason_codes, executed) == ("DENY", ("RC-401",), 0) and gw.calls == []


def test_gateway_state_failure_denies_block_and_unblock(policy, tmp_path):
    for proposal in (8, 9):
        enf, gw = adapter(policy, gateway=FakeGateway(state_error=RuntimeError("curl timeout")))
        d, executed, rec = run(policy, tmp_path, enf, proposal)
        assert (d.decision, d.reason_codes, executed) == ("DENY", ("RC-402",), 0), proposal
        assert rec["label"]["registry_ok"] is False and gw.calls == []


def test_gateway_refusal_is_logged_as_failed(policy, tmp_path):
    enf, _ = adapter(policy, gateway=FakeGateway(reply=lambda kw: {"ok": False, "error": "nft lỗi"}))
    d, executed, rec = run(policy, tmp_path, enf, 8)
    assert d.decision == "ALLOW" and executed is None
    assert rec["execution_status"] == "failed" and rec["executed_id"] is None


def test_checker_agrees_label_is_gateway_derived(policy, tmp_path):
    enf, _ = adapter(policy, [nft_rule(S2, 5, comment="saferl:block_ip:10.10.1.21:ttl=60")],
                     registry={S2: {"target": S2}})
    _, _, rec = run(policy, tmp_path, enf, 8)
    checker = IndependentChecker(POLICY_PATH)
    assert checker.repeat_state(8, rec["label"]) == "REPEAT"


def test_failed_apply_does_not_report_the_previous_enforce_time(policy, monkeypatch):
    enf, _ = adapter(policy)
    enf.apply(7)
    enf.last_apply_ms = 40.0                          # lệnh trước đo được 40ms

    def unsupported(spec):
        raise UnsupportedAction("op chưa hỗ trợ")
    monkeypatch.setattr(enf, "_request", unsupported)
    with pytest.raises(UnsupportedAction):
        enf.apply(8)                                  # ném trước khi gọi gateway
    monkeypatch.undo()
    assert enf.last_apply_ms == 0.0
    enf.last_apply_ms = 40.0
    with pytest.raises(ValueError):
        enf.apply(999)                                # ID ngoài catalog
    assert enf.last_apply_ms == 0.0


# ---------- enforce_ms (gateway báo) tách khỏi số đo phía gọi (#49) ----------

def test_adapter_keeps_the_gateway_reported_time_apart_from_the_wall_time(policy):
    gw = FakeGateway(reply=lambda kw: {"ok": True, "action": "rate_limit", "target": S2, "ttl": 60, "enforce_ms": 12.5})
    enf, _ = adapter(policy, gateway=gw)
    enf.apply(7)
    assert enf.last_gateway_ms == 12.5
    assert enf.last_apply_ms >= 0.0 and enf.last_apply_ms != 12.5


def test_gateway_time_is_zero_when_nothing_was_sent_or_the_reply_has_none(policy):
    enf, _ = adapter(policy)
    enf.apply(7)                                      # phản hồi không có enforce_ms
    assert enf.last_gateway_ms == 0.0
    enf.last_gateway_ms = 9.0
    enf.apply(0)                                      # no_op: không gọi gateway
    assert enf.last_gateway_ms == 0.0
    enf.last_gateway_ms = 9.0
    with pytest.raises(ValueError):
        enf.apply(999)
    assert enf.last_gateway_ms == 0.0


def test_gateway_time_is_kept_when_the_gateway_rejects(policy):
    gw = FakeGateway(reply=lambda kw: {"ok": False, "error": "nft lỗi", "enforce_ms": 3.5})
    enf, _ = adapter(policy, gateway=gw)
    with pytest.raises(GatewayError):
        enf.apply(7)
    assert enf.last_gateway_ms == 3.5
