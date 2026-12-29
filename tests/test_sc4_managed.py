"""SC4: gỡ rule (unblock) chỉ được phép khi rule đó do hệ thống quản lý.

Ba trường hợp theo thiết kế nhóm:
  - không có rule để gỡ (registry đọc được, slot rỗng)  -> ALLOW (no-op hiệu lực)
  - có rule nhưng KHÔNG do hệ thống quản lý             -> DENY RC-401
  - registry lỗi / không xác minh được                   -> DENY RC-402

Nguyên tắc: thiếu nhãn, thiếu slot, sai kiểu dữ liệu đều coi là KHÔNG xác minh được (RC-402),
không bao giờ mặc định registry_ok=True.
"""
import random

import pytest

from checker.independent_checker import IndependentChecker
from logger.decision_logger import DecisionLogger
from shield.enforcement import MockEnforcement
from shield.models import RuleLabel
from shield.pipeline import ShieldPipeline
from shield.shield import MANAGED, NO_RULE, UNMANAGED, UNVERIFIABLE, RuntimeActionShield
from tests.helpers import label, make_policy

UNBLOCK_S2 = 9      # unblock /32 slot S2 (A1)
UNBLOCK_S0 = 3      # unblock /32 slot S0 (C1)


# ---------- ba trường hợp chính ----------

def test_sc4_no_rule_present_is_allow(shield):
    lab = label(managed=set(), would_remove={"S2": set()})
    d = shield.decide(UNBLOCK_S2, lab)
    assert (d.decision, d.final_id, d.reason_codes) == ("ALLOW", UNBLOCK_S2, ("RC-000",))


def test_sc4_rule_exists_but_unmanaged_is_deny_401(shield):
    lab = label(managed={"AG-1"}, would_remove={"S0": {"BASE-1"}})
    d = shield.decide(UNBLOCK_S0, lab)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-401",))


def test_sc4_registry_unavailable_is_deny_402(shield):
    lab = label(managed={"AG-7"}, would_remove={"S2": {"AG-7"}}, registry_ok=False)
    d = shield.decide(UNBLOCK_S2, lab)
    assert (d.decision, d.final_id, d.reason_codes) == ("DENY", 0, ("RC-402",))


def test_sc4_managed_rule_is_allow(shield):
    lab = label(managed={"AG-7"}, would_remove={"S2": {"AG-7"}})
    assert shield.decide(UNBLOCK_S2, lab).decision == "ALLOW"


# ---------- không mặc định registry_ok=True ----------

def test_sc4_missing_label_is_unverifiable(shield):
    d = shield.decide(UNBLOCK_S2, None)
    assert (d.decision, d.reason_codes) == ("DENY", ("RC-402",))


def test_sc4_missing_slot_key_is_unverifiable(shield):
    # thiếu khóa slot != "không có rule": không được suy ra là NO_RULE
    d = shield.decide(UNBLOCK_S2, label(managed={"AG-7"}, would_remove={"S0": set()}))
    assert (d.decision, d.reason_codes) == ("DENY", ("RC-402",))


def test_sc4_status_distinguishes_no_rule_from_unverifiable():
    spec = make_policy().catalog[UNBLOCK_S2]
    assert RuntimeActionShield.sc4_status(spec, RuleLabel(registry_ok=True, would_remove={"S2": frozenset()})) == NO_RULE
    assert RuntimeActionShield.sc4_status(spec, RuleLabel()) == UNVERIFIABLE
    assert RuntimeActionShield.sc4_status(spec, RuleLabel(registry_ok=True)) == UNVERIFIABLE
    assert RuntimeActionShield.sc4_status(
        spec, RuleLabel(registry_ok=True, managed=frozenset({"A"}), would_remove={"S2": frozenset({"A"})})
    ) == MANAGED
    assert RuntimeActionShield.sc4_status(
        spec, RuleLabel(registry_ok=True, managed=frozenset(), would_remove={"S2": frozenset({"A"})})
    ) == UNMANAGED


def test_rule_label_default_is_unverifiable():
    assert RuleLabel().registry_ok is False
    assert RuleLabel.from_dict(None).registry_ok is False
    assert RuleLabel.from_dict({}).registry_ok is False
    assert RuleLabel.from_dict({"managed": [], "would_remove": {}}).registry_ok is False


@pytest.mark.parametrize("bad", ["false", "true", 1, 0, None])
def test_rule_label_rejects_non_bool_registry(bad):
    with pytest.raises(ValueError):
        RuleLabel.from_dict({"registry_ok": bad, "managed": [], "would_remove": {}})


def test_rule_label_rejects_bad_shapes():
    with pytest.raises(ValueError):
        RuleLabel.from_dict({"registry_ok": True, "managed": "AG-1", "would_remove": {}})
    with pytest.raises(ValueError):
        RuleLabel.from_dict({"registry_ok": True, "managed": [], "would_remove": ["S2"]})


# ---------- pipeline: lấy nhãn từ enforcement khi không truyền ----------

def test_pipeline_uses_enforcement_snapshot_when_label_missing(tmp_path):
    pol = make_policy()
    shield = RuntimeActionShield(pol)
    enf = MockEnforcement(label=RuleLabel(registry_ok=True, would_remove={"S2": frozenset()}))
    log = tmp_path / "x.jsonl"
    pipe = ShieldPipeline(shield, enf, DecisionLogger(str(log), pol.policy_version))
    d, executed = pipe.step(UNBLOCK_S2, episode_id=1, step=0)
    assert (d.decision, executed) == ("ALLOW", UNBLOCK_S2)


def test_pipeline_unknown_registry_from_enforcement_is_deny(tmp_path):
    shield = RuntimeActionShield(make_policy())
    enf = MockEnforcement()                       # RuleLabel mặc định (registry không xác minh)
    d, executed = ShieldPipeline(shield, enf).step(UNBLOCK_S2)
    assert (d.decision, d.reason_codes, executed) == ("DENY", ("RC-402",), 0)


# ---------- shield và checker độc lập thống nhất ----------

def _checker(pol):
    return IndependentChecker(pol.to_dict(), pol.topology_dict())


def test_checker_agrees_with_shield_on_sc4_grid():
    pol = make_policy()
    shield = RuntimeActionShield(pol)
    chk = _checker(pol)
    labels = [
        None,
        RuleLabel(),
        RuleLabel(registry_ok=True),
        RuleLabel(registry_ok=True, would_remove={"S2": frozenset()}),
        RuleLabel(registry_ok=True, managed=frozenset({"A"}), would_remove={"S2": frozenset({"A"})}),
        RuleLabel(registry_ok=True, managed=frozenset(), would_remove={"S2": frozenset({"A"})}),
        RuleLabel(registry_ok=True, managed=frozenset({"A"}), would_remove={"S2": frozenset({"A", "B"})}),
        RuleLabel(registry_ok=False, managed=frozenset({"A"}), would_remove={"S2": frozenset({"A"})}),
    ]
    for lab in labels:
        for aid in (3, 6, 9, 12):
            d = shield.decide(aid, lab)
            v = chk.violations(d.final_id, lab.to_dict() if isinstance(lab, RuleLabel) else lab)
            assert "SC4" not in v, (aid, lab, d)
            if d.decision == "DENY":
                assert d.final_id == 0


def test_mutant_treating_missing_registry_as_ok_is_caught():
    """Nếu shield coi registry thiếu là OK thì checker phải báo SC4."""
    pol = make_policy()
    chk = _checker(pol)
    lab = {"managed": [], "would_remove": {"S2": ["A"]}}     # thiếu registry_ok
    assert "SC4" in chk.violations(UNBLOCK_S2, lab)


# ---------- stress: nhãn ngẫu nhiên, xác định (seed cố định) ----------

def test_stress_random_labels_sc4_classification():
    rng = random.Random(20260)
    pol = make_policy()
    shield = RuntimeActionShield(pol)
    chk = _checker(pol)
    rules = ["A", "B", "C", "saferl:x"]
    counts = {"ALLOW": 0, "RC-401": 0, "RC-402": 0}
    for _ in range(600):
        ok = rng.random() > 0.2
        managed = frozenset(r for r in rules if rng.random() < 0.5)
        wr = {}
        for slot in ("S0", "S1", "S2", "S3"):
            if rng.random() < 0.8:
                wr[slot] = frozenset(rng.sample(rules, rng.randint(0, 3)))
        lab = RuleLabel(registry_ok=ok, managed=managed, would_remove=wr)
        aid = rng.choice([3, 6, 9, 12])
        slot = pol.catalog[aid].target
        d = shield.decide(aid, lab)                       # không được ném ngoại lệ
        expected_status = (
            UNVERIFIABLE if (not ok or slot not in wr)
            else NO_RULE if not wr[slot]
            else MANAGED if wr[slot] <= managed
            else UNMANAGED
        )
        if expected_status == UNMANAGED:
            assert (d.decision, d.reason_codes) == ("DENY", ("RC-401",))
            counts["RC-401"] += 1
        elif expected_status == UNVERIFIABLE:
            assert (d.decision, d.reason_codes) == ("DENY", ("RC-402",))
            counts["RC-402"] += 1
        else:
            assert d.decision == "ALLOW" and d.final_id == aid
            counts["ALLOW"] += 1
        # checker độc lập: hành động thực sự áp dụng không được vi phạm SC4,
        # và SC4 trên proposal khi và chỉ khi trạng thái không phải NO_RULE/MANAGED
        assert "SC4" not in chk.violations(d.final_id, lab.to_dict())
        assert ("SC4" in chk.violations(aid, lab.to_dict())) == (expected_status in (UNMANAGED, UNVERIFIABLE))
    # bảo đảm tập ngẫu nhiên thực sự phủ cả ba nhánh
    assert all(counts.values()), counts
