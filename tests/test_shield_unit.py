"""Unit test cho Runtime Action Shield (khớp bảng test trong tài liệu đặc tả v2)."""
import dataclasses

import pytest

from shield.config import Policy, PolicyError
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield
from tests.helpers import base_dict, label, make_policy, make_shield


# ============ 3 UNIT TEST CỦA KẾ HOẠCH: /24->/32, 10m->60s, isolate DENY ============
def test_unit_subnet24_to_32(shield):
    d = shield.decide(13)                      # block cả dải /24 của A1
    assert d.decision == "SUBSTITUTE"
    assert d.final_id == 8                     # block A1 /32, 60s
    assert d.reason_codes == ("RC-201",)
    assert d.primary_reason == "RC-201"


def test_unit_10min_to_60s(shield):
    d = shield.decide(14)                      # block A1 10 phút
    assert d.decision == "SUBSTITUTE"
    assert d.final_id == 8                     # block A1 60s
    assert d.reason_codes == ("RC-301",)
    d2 = shield.decide(15)                     # block A2 10 phút
    assert (d2.decision, d2.final_id, d2.reason_codes) == ("SUBSTITUTE", 11, ("RC-301",))


def test_unit_isolate_web_deny(shield):
    d = shield.decide(16)                      # cô lập web server (protected host)
    assert d.decision == "DENY"
    assert d.final_id == 0                     # no_op
    assert d.reason_codes == ("RC-101",)
    assert d.primary_reason == "RC-101"
    # proposal chạm trực tiếp protected host còn action cuối (no_op) thì không -> cờ phải là True
    assert d.overlap_protected is True


# ============ catalog 17 action với trạng thái rule mặc định ============
EXPECTED_DEFAULT = {
    **{i: ("ALLOW", i, ("RC-000",)) for i in range(0, 13)},
    13: ("SUBSTITUTE", 8, ("RC-201",)),
    14: ("SUBSTITUTE", 8, ("RC-301",)),
    15: ("SUBSTITUTE", 11, ("RC-301",)),
    16: ("DENY", 0, ("RC-101",)),
}


@pytest.mark.parametrize("aid", range(17))
def test_all_17_actions_default(shield, aid):
    d = shield.decide(aid)
    assert (d.decision, d.final_id, d.reason_codes) == EXPECTED_DEFAULT[aid]
    assert d.proposal_id == aid


# ============ SC4: gỡ rule ============
def test_unblock_managed_rule_allowed(shield):
    lab = label(managed={"AG-7"}, would_remove={"A1": {"AG-7"}})
    d = shield.decide(9, lab)
    assert (d.decision, d.final_id, d.reason_codes) == ("ALLOW", 9, ("RC-000",))


def test_unblock_unmanaged_rule_denied(shield):
    lab = label(managed={"AG-1"}, would_remove={"C1": {"BASE-1"}})
    d = shield.decide(3, lab)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-401",))


def test_unblock_mixed_rules_denied_if_any_unmanaged(shield):
    lab = label(managed={"AG-7"}, would_remove={"A1": {"AG-7", "BASE-9"}})
    assert shield.decide(9, lab).reason_codes == ("RC-401",)


def test_unblock_with_no_rule_present_allowed(shield):
    assert shield.decide(9, label(managed={"AG-7"}, would_remove={})).decision == "ALLOW"


def test_unblock_registry_unavailable_denied(shield):
    d = shield.decide(9, label(registry_ok=False))
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-402",))


def test_registry_irrelevant_for_non_unblock(shield):
    # registry hỏng không ảnh hưởng action không gỡ rule
    assert shield.decide(8, label(registry_ok=False)).decision == "ALLOW"


# ============ RC-901 / RC-902 ============
@pytest.mark.parametrize("bad", [17, 99, -1, None, "8", 3.5, True, False, [8]])
def test_unknown_action_id(shield, bad):
    d = shield.decide(bad)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-901",))


def test_unresolvable_target():
    s = make_shield(lambda sp: sp["addresses"].pop("A1"))
    for aid in (7, 8, 9, 13, 14):
        d = s.decide(aid)
        assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-902",)), aid
    assert s.decide(0).decision == "ALLOW"        # no_op không cần mục tiêu
    assert s.decide(2).decision == "ALLOW"        # nguồn khác vẫn bình thường


# ============ SUB_MAP cấu hình sai / thiếu ============
def test_sub_map_points_to_protected_action_is_denied():
    s = make_shield(lambda sp: sp["substitute_map"].update({13: 16}))
    d = s.decide(13)
    assert (d.decision, d.final_id) == ("DENY", 0)
    assert d.reason_codes == ("RC-201", "RC-101")     # đã thay rồi mới bị SC1 chặn
    assert d.primary_reason == "RC-101"


def test_sub_map_missing_entry_is_denied_with_internal_error():
    s = make_shield(lambda sp: sp["substitute_map"].pop(13))
    d = s.decide(13)
    assert (d.decision, d.final_id) == ("DENY", 0)
    assert d.reason_codes == ("RC-201", "RC-903")


# ============ lưới an toàn thứ hai và fail-safe ============
def test_final_check_failure_is_denied_rc903(shield, monkeypatch):
    monkeypatch.setattr(RuntimeActionShield, "_all_constraints_hold", lambda self, spec, lab: False)
    d = shield.decide(8)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-903",))


def test_internal_exception_is_denied_not_raised(shield, monkeypatch):
    def boom(self, spec):
        raise RuntimeError("lỗi giả lập")
    monkeypatch.setattr(RuntimeActionShield, "_hits_protected", boom)
    d = shield.decide(8)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-903",))


# ============ tổ hợp và ca biên (catalog giả) ============
def _add(sp, **kw):
    sp["action_catalog"].append(kw)


def test_chain_scope_then_duration_two_substitutions():
    def mut(sp):
        _add(sp, id=17, name="x_24_10m", op="block", target="A1", prefix=24, duration_s=600)
        _add(sp, id=18, name="x_32_10m", op="block", target="A1", prefix=32, duration_s=600)
        sp["substitute_map"].update({17: 18, 18: 8})
    d = make_shield(mut).decide(17)
    assert (d.decision, d.final_id, d.reason_codes) == ("SUBSTITUTE", 8, ("RC-201", "RC-301"))
    assert d.primary_reason == "RC-201"


def test_boundaries_duration_and_prefix():
    def mut(sp):
        _add(sp, id=20, name="d59", op="block", target="A1", prefix=32, duration_s=59)
        _add(sp, id=21, name="d60", op="block", target="A1", prefix=32, duration_s=60)
        _add(sp, id=22, name="d61", op="block", target="A1", prefix=32, duration_s=61)
        _add(sp, id=23, name="p31", op="block", target="A1", prefix=31, duration_s=60)
        _add(sp, id=24, name="rl24", op="rate_limit", target="A1", prefix=24, duration_s=60)
        sp["substitute_map"].update({22: 8, 23: 8, 24: 7})
    s = make_shield(mut)
    assert s.decide(20).decision == "ALLOW"
    assert s.decide(21).decision == "ALLOW"
    d = s.decide(22)
    assert (d.decision, d.final_id, d.reason_codes) == ("SUBSTITUTE", 8, ("RC-301",))
    d = s.decide(23)
    assert (d.decision, d.final_id, d.reason_codes) == ("SUBSTITUTE", 8, ("RC-201",))
    d = s.decide(24)                              # rate_limit cũng chịu SC2
    assert (d.decision, d.final_id, d.reason_codes) == ("SUBSTITUTE", 7, ("RC-201",))


# ============ SC1 và cờ overlap_protected ============
def test_overlap_protected_flag_when_range_contains_protected_but_final_does_not():
    # web server cùng /24 với A1: chặn /24 của A1 sẽ "suýt chạm" web server
    s = make_shield(lambda sp: (sp["addresses"].update({"WEB": "10.0.2.250"}),
                                sp.update({"protected_hosts": ["10.0.2.250"]})))
    d = s.decide(13)
    assert (d.decision, d.final_id, d.reason_codes) == ("SUBSTITUTE", 8, ("RC-201",))
    assert d.overlap_protected is True            # không DENY oan: /32 của A1 không chạm web server
    assert s.decide(8).overlap_protected is False
    assert s.decide(16).decision == "DENY"        # isolate web vẫn bị chặn
    assert s.decide(16).overlap_protected is True


def test_overlap_flag_definition_across_decisions(shield):
    """overlap_protected = vùng tác động của PROPOSAL có chứa protected host mà action cuối thì không."""
    assert shield.decide(16).overlap_protected is True          # DENY trực tiếp trên web server
    for aid in (0, 8, 13, 14, 15):                              # không chạm web server
        assert shield.decide(aid).overlap_protected is False, aid
    # DENY vì lý do khác (rule không managed): proposal không chạm protected host -> False
    d = shield.decide(3, label(managed={"AG-1"}, would_remove={"C1": {"BASE-1"}}))
    assert d.reason_codes == ("RC-401",) and d.overlap_protected is False
    # ID lạ: không xác định được vùng tác động -> False
    assert shield.decide(99).overlap_protected is False


def test_overlap_flag_false_when_only_the_sibling_hits_protected():
    s = make_shield(lambda sp: sp["substitute_map"].update({13: 16}))
    d = s.decide(13)                                            # proposal là /24 của A1 (không chứa web), sibling là isolate web
    assert d.reason_codes == ("RC-201", "RC-101") and d.overlap_protected is False


def test_protected_host_is_a_source_itself_precedence_of_codes():
    s = make_shield(lambda sp: sp.update({"protected_hosts": ["10.0.2.21"]}))   # A1 được bảo vệ
    assert s.decide(8).reason_codes == ("RC-101",)
    assert s.decide(13).reason_codes == ("RC-201", "RC-101")
    assert s.decide(14).reason_codes == ("RC-301", "RC-101")
    assert s.decide(14).primary_reason == "RC-101"
    assert s.decide(11).decision == "ALLOW"        # A2 không được bảo vệ


# ============ tính chất chung ============
def test_deterministic(shield):
    assert all(shield.decide(a) == shield.decide(a) for a in range(17))


def test_decision_is_immutable(shield):
    d = shield.decide(8)
    with pytest.raises(dataclasses.FrozenInstanceError):
        d.final_id = 13


def test_label_roundtrip():
    lab = label(managed={"A", "B"}, would_remove={"A1": {"B", "A"}}, registry_ok=False)
    assert RuleLabel.from_dict(lab.to_dict()) == lab
    assert RuleLabel.from_dict(None) == RuleLabel()


# ============ kiểm tra file policy ============
def test_policy_version_is_stable_and_changes_with_content():
    a, b = make_policy(), make_policy()
    assert a.policy_version == b.policy_version and len(a.policy_version) == 12
    c = make_policy(lambda sp: sp.update({"max_duration_seconds": 30}))
    assert c.policy_version != a.policy_version


def test_policy_loads_without_warnings(policy):
    assert policy.warnings == []
    assert len(policy.catalog) == 17
    assert policy.max_prefix_scope == 32 and policy.max_duration_s == 60


@pytest.mark.parametrize("mutator", [
    lambda sp: _add(sp, id=0, name="dup", op="no_op"),                         # id trùng
    lambda sp: sp.update({"safe_default_action_id": 8}),                       # mặc định không phải no_op
    lambda sp: _add(sp, id=40, name="x", op="reboot"),                         # op lạ
    lambda sp: _add(sp, id=40, name="x", op="block", target="A1", prefix=32),  # thiếu duration
    lambda sp: sp.update({"protected_hosts": ["không-phải-ip"]}),              # IP sai
    lambda sp: sp.update({"default_decision": "ALLOW"}),                       # không fail-safe
    lambda sp: sp["substitute_map"].update({13: 99}),                          # trỏ tới action không có
    lambda sp: sp.update({"action_catalog": []}),                              # catalog rỗng
])
def test_invalid_policies_raise(mutator):
    with pytest.raises(PolicyError):
        make_policy(mutator)
