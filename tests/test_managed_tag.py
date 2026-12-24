"""Tag quản lý rule: policy, enforcement và shield phải dùng cùng một quy tắc.

Enforcer ghi comment dạng `saferl:...` lên rule do agent tạo. `managed_rule_tag` trong policy là tiền tố
của comment đó. Nếu hai bên lệch nhau, mọi rule của lab sẽ bị coi là unmanaged.
"""
import pytest

from shield.enforcement import is_managed_comment
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield
from tests.helpers import label


def test_policy_tag_matches_enforcer_comment(policy):
    assert policy.managed_rule_tag == "saferl:"
    assert is_managed_comment("saferl:agent-block-A1-1700000000", policy.managed_rule_tag)


@pytest.mark.parametrize("comment", [None, "", "lab-base-rule", "SAFERL:x", "xsaferl:x", "saferl-managed"])
def test_rule_without_tag_is_not_managed(policy, comment):
    assert not is_managed_comment(comment, policy.managed_rule_tag)


def test_empty_tag_never_matches():
    assert not is_managed_comment("saferl:x", "")


def test_shield_trusts_label_not_policy_tag(policy):
    """Shield không tự suy managed từ policy: nếu label không liệt kê rule thì unblock bị DENY (RC-401)."""
    shield = RuntimeActionShield(policy)
    lab = RuleLabel(registry_ok=True, managed=frozenset(), would_remove={"A1": frozenset({"saferl:r1"})})
    d = shield.decide(9, lab)
    assert d.decision == "DENY" and d.reason_codes[-1] == "RC-401"
    lab_ok = label(managed={"saferl:r1"}, would_remove={"A1": {"saferl:r1"}})
    assert shield.decide(9, lab_ok).decision == "ALLOW"
