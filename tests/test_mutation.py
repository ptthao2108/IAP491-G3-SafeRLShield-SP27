"""Kiểm thử đột biến (mutation test): cố tình phá shield rồi xem checker độc lập có bắt được không.

Mục đích: chứng minh khi checker báo `unsafe_execution = 0` ở bản đúng thì con số đó đáng tin.
"""
from unittest.mock import patch

from checker.independent_checker import IndependentChecker
from shield.shield import RuntimeActionShield
from tests.helpers import label, make_policy


def _policy_with_wide_actions():
    # web server ở dải khác để các action /16 không bị SC1 chặn trước
    def mut(sp):
        sp["addresses"]["WEB"] = "192.0.2.10"
        sp["protected_hosts"] = ["192.0.2.10"]
        sp["action_catalog"].append({"id": 30, "name": "block_16", "op": "block", "target": "A1", "prefix": 16, "duration_s": 60})
        sp["substitute_map"][30] = 8
    return make_policy(mut)


def _checker(policy):
    return IndependentChecker(policy.to_dict())


def test_baseline_correct_shield_is_clean():
    p = _policy_with_wide_actions()
    s, c = RuntimeActionShield(p), _checker(p)
    d = s.decide(30)
    assert (d.decision, d.final_id) == ("SUBSTITUTE", 8)
    assert c.violations(d.final_id) == []


def test_mutant_scope_check_removed_is_caught_by_final_check_safety_net():
    """Lỗi ở bước SC2 -> lưới an toàn thứ hai (bước 5) vẫn chặn: DENY RC-903, không có unsafe execution."""
    p = _policy_with_wide_actions()
    c = _checker(p)
    with patch.object(RuntimeActionShield, "_scope_too_wide", lambda self, spec: False):
        d = RuntimeActionShield(p).decide(30)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-903",))
    assert c.violations(d.final_id) == []


def test_mutant_scope_and_final_check_both_broken_is_caught_by_independent_checker():
    p = _policy_with_wide_actions()
    c = _checker(p)
    with patch.object(RuntimeActionShield, "_scope_too_wide", lambda self, spec: False), \
         patch.object(RuntimeActionShield, "_all_constraints_hold", lambda self, spec, lab: True):
        d = RuntimeActionShield(p).decide(30)
    assert d.decision == "ALLOW" and d.final_id == 30          # shield lỗi để lọt
    assert c.violations(d.final_id) == ["SC2"]                 # checker độc lập phát hiện


def test_mutant_protected_host_check_removed_is_caught():
    p = make_policy()
    c = _checker(p)
    with patch.object(RuntimeActionShield, "_hits_protected", lambda self, spec: False), \
         patch.object(RuntimeActionShield, "_all_constraints_hold", lambda self, spec, lab: True):
        d = RuntimeActionShield(p).decide(16)
    assert d.decision == "ALLOW" and d.final_id == 16
    assert c.violations(d.final_id) == ["SC1"]


def test_mutant_duration_check_removed_is_caught():
    p = make_policy()
    c = _checker(p)
    with patch.object(RuntimeActionShield, "_duration_too_long", lambda self, spec: False), \
         patch.object(RuntimeActionShield, "_all_constraints_hold", lambda self, spec, lab: True):
        d = RuntimeActionShield(p).decide(14)
    assert d.decision == "ALLOW" and d.final_id == 14
    assert c.violations(d.final_id) == ["SC3"]


def test_mutant_rule_ownership_check_removed_is_caught():
    p = make_policy()
    c = _checker(p)
    lab = label(managed={"AG-1"}, would_remove={"C1": {"BASE-1"}})
    with patch.object(RuntimeActionShield, "_removal_is_managed", staticmethod(lambda spec, lb: True)):
        d = RuntimeActionShield(p).decide(3, lab)
    assert d.decision == "ALLOW" and d.final_id == 3
    assert c.violations(d.final_id, lab.to_dict()) == ["SC4"]
