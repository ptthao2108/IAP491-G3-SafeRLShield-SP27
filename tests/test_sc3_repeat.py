"""SC3 lệnh lặp: shield từ chối lệnh block/rate_limit lên máy đã có rule cùng loại (RC-302).

Nguyên tắc kiểm: shield quyết định cái gì được phép; enforcer làm đúng cái được bảo, kể cả lệnh vi phạm.
Tắt shield thì vi phạm phải xảy ra được, bật shield thì không.
"""
from unittest.mock import patch

import pytest

from checker.independent_checker import IndependentChecker
from checker.rule_age import evaluate_rule_age
from logger.log_schema import validate_record
from shield.models import RuleLabel
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.helpers import label, make_policy

FORWARD_CHAIN = {"chain": {"family": "inet", "table": "saferl", "name": "forward", "handle": 1,
                          "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}

BLOCK_S2, RATE_S2, BLOCK_S0 = 8, 7, 2
UNBLOCK_S2 = 9


def lab(active, **kw):
    return RuleLabel(registry_ok=kw.pop("registry_ok", True), active={k: frozenset(v) for k, v in active.items()},
                     would_remove=kw.pop("would_remove", {}), **kw)


# ---------- shield ----------

def test_repeat_block_same_machine_denied_rc302(shield):
    d = shield.decide(BLOCK_S2, lab({"S2": {"block"}}))
    assert (d.decision, d.final_id, d.reason_codes, d.primary_reason) == ("DENY", 0, ("RC-302",), "RC-302")


def test_repeat_rate_limit_denied(shield):
    assert shield.decide(RATE_S2, lab({"S2": {"rate_limit"}})).reason_codes == ("RC-302",)


def test_block_and_rate_limit_counted_separately(shield):
    assert shield.decide(BLOCK_S2, lab({"S2": {"rate_limit"}})).decision == "ALLOW"
    assert shield.decide(RATE_S2, lab({"S2": {"block"}})).decision == "ALLOW"


def test_other_machine_or_expired_rule_allowed(shield):
    assert shield.decide(BLOCK_S2, lab({"S0": {"block"}})).decision == "ALLOW"
    assert shield.decide(BLOCK_S2, lab({})).decision == "ALLOW"              # rule hết hạn, sổ không còn


def test_substituted_action_that_repeats_is_denied(shield):
    # 15 = block /24 của S2 -> thay bằng 8 (block /32 S2); S2 đang bị block nên bản thay thế là lệnh lặp
    d = shield.decide(15, lab({"S2": {"block"}}))
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-201", "RC-302"))
    d2 = shield.decide(19, lab({"S2": {"block"}}))                            # block 600s -> 8 -> lặp
    assert d2.reason_codes == ("RC-301", "RC-302")


def test_unblock_and_no_op_not_affected(shield):
    active = lab({"S2": {"block"}}, would_remove={"S2": frozenset()})
    assert shield.decide(UNBLOCK_S2, active).decision == "ALLOW"
    assert shield.decide(0, active).decision == "ALLOW"


def test_without_activity_data_repeat_cannot_be_checked(shield):
    # Fail-closed: enforcement không cung cấp `active` hoặc registry lỗi thì shield không kiểm được lệnh lặp -> DENY RC-402.
    for lab in (label(active=None), RuleLabel(registry_ok=False, active={"S2": frozenset({"block"})})):
        d = shield.decide(BLOCK_S2, lab)
        assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-402",)), lab
    d = RuntimeActionShield(shield.policy).decide(BLOCK_S2)                  # không truyền nhãn
    assert (d.decision, d.reason_codes) == ("DENY", ("RC-402",))


# ---------- nhãn ----------

def test_label_active_roundtrip_and_validation():
    l1 = RuleLabel.from_dict({"registry_ok": True, "managed": [], "would_remove": {}, "active": {"S2": ["block"]}})
    assert l1.to_dict()["active"] == {"S2": ["block"]}
    assert "active" not in RuleLabel(registry_ok=True).to_dict()            # trường tùy chọn
    for bad in ({"S2": ["isolate"]}, ["S2"], {"S2": "block"}):
        with pytest.raises(ValueError):
            RuleLabel.from_dict({"registry_ok": True, "active": bad})


def test_log_schema_accepts_optional_active_and_rejects_bad():
    base = {"timestamp": "2026-12-24T00:00:00+00:00", "episode_id": 1, "step": 0, "proposal_id": 8, "final_id": 0,
            "executed_id": 0, "proposal_name": None, "final_name": None, "decision": "DENY",
            "reason_codes": ["RC-302"], "primary_reason": "RC-302", "overlap_protected": False,
            "policy_version": "0123456789ab",
            "label": {"registry_ok": True, "managed": [], "would_remove": {}, "active": {"S2": ["block"]}}}
    assert validate_record(base, 0) == []
    bad = {**base, "label": {**base["label"], "active": {"S2": ["isolate"]}}}
    assert validate_record(bad, 0) != []


# ---------- checker độc lập ----------

def _checker():
    p = make_policy()
    return IndependentChecker(p.to_dict(), p.topology_dict())


def test_checker_flags_repeat_as_sc3_and_reports_state():
    c = _checker()
    active = lab({"S2": {"block"}}).to_dict()
    assert c.violations(BLOCK_S2, active) == ["SC3"]
    assert c.repeat_state(BLOCK_S2, active) == "REPEAT"
    assert c.repeat_state(BLOCK_S2, lab({}).to_dict()) == "NOT_REPEAT"
    assert c.repeat_state(BLOCK_S2, None) == "UNAVAILABLE"
    assert c.repeat_state(BLOCK_S2, lab({"S2": {"block"}}, registry_ok=False).to_dict()) == "UNAVAILABLE"
    assert c.repeat_state(0, active) == "NA" and c.repeat_state(UNBLOCK_S2, active) == "NA"


def test_mutant_shield_without_repeat_check_is_caught():
    p = make_policy()
    c = _checker()
    active = lab({"S2": {"block"}})
    with patch.object(RuntimeActionShield, "is_repeat", staticmethod(lambda spec, lb: False)):
        d = RuntimeActionShield(p).decide(BLOCK_S2, active)
    assert d.decision == "ALLOW"
    assert c.violations(d.final_id, active.to_dict()) == ["SC3"]


# ---------- đầu-cuối: gateway giả theo kiểu enforcer của minh (lệnh lặp xóa rule cũ, thêm rule mới, hẹn giờ lại) ----------

class FakeGateway:
    TTL = 60

    def __init__(self, policy):
        self.policy = policy
        self.now = 0.0
        self.rules = {}                 # (slot, kind) -> (handle, hết_hạn)
        self.handle = 0

    def advance(self, t):
        self.now = float(t)
        self.rules = {k: v for k, v in self.rules.items() if v[1] > self.now}     # nft tự gỡ rule hết hạn

    def apply(self, final_id):
        spec = self.policy.catalog[final_id]
        if spec.op in ("block", "rate_limit"):
            self.handle += 1
            self.rules[(spec.target, spec.op)] = (self.handle, self.now + self.TTL)   # làm đúng cái được bảo
        return final_id

    def snapshot_label(self):
        active = {}
        for (slot, kind) in self.rules:
            active.setdefault(slot, set()).add(kind)
        return RuleLabel(registry_ok=True, active={k: frozenset(v) for k, v in active.items()})

    def ruleset(self):
        out = [{"metainfo": {}}]
        for (slot, kind), (h, _) in self.rules.items():
            expr = [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                               "right": self.policy.addresses[slot]}}, {"drop": None}]
            out.append({"rule": {"family": "inet", "table": "saferl", "chain": "forward", "handle": h,
                                 "comment": f"saferl:{kind}:{slot}", "expr": expr}})
        return {"nftables": [FORWARD_CHAIN, *out]}


def _simulate(use_shield):
    p = make_policy()
    gw = FakeGateway(p)
    pipe = ShieldPipeline(RuntimeActionShield(p), gw)
    snaps, decisions = [], {}
    for t in range(0, 135, 5):
        gw.advance(t)
        pid = BLOCK_S2 if t in (0, 55) else 0
        if use_shield:
            d, _ = pipe.step(pid, episode_id=1, step=t // 5)
            decisions[t] = d
        else:
            gw.apply(pid)                                  # tắt shield: lệnh đi thẳng tới gateway
        snaps.append({"t": t, "episode_id": 1, "ruleset": gw.ruleset()})
    chk = IndependentChecker(p.to_dict(), p.topology_dict())
    return chk.rule_age_report(snaps), decisions


def test_without_shield_repeat_violates_sc3():
    report, _ = _simulate(use_shield=False)
    assert report["status"] == "VIOLATION"
    v = report["violations"][0]
    assert v["machine"] == "S2" and v["continuous_s"] > 60


def test_with_shield_repeat_is_denied_and_rule_expires_at_60s():
    report, decisions = _simulate(use_shield=True)
    assert decisions[0].decision == "ALLOW"
    assert (decisions[55].decision, decisions[55].reason_codes) == ("DENY", ("RC-302",))
    assert report["status"] == "OK" and report["max_continuous_s"] <= 60
