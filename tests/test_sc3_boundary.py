"""SC3 ở ranh giới hết hạn: rule vừa hết hạn rồi bị block lại ngay.

Phía enforcer/shield: slot vừa hết hạn trong dung sai vẫn tính là đang bị hạn chế, nên lệnh block lặp bị DENY RC-302
(run `rc302_meta_check`, bước 32: rule cũ hết hạn và rule mới áp cách nhau 0,09s, S0 bị chặn liền ~120s).
Phía checker: rule mới cách rule cũ quá dung sai thì đồng hồ SC3 bắt đầu lại (bước 60: khoảng trống 3,9-4,9s, trước đó
bị báo nhầm vì snapshot cách nhau 5s). Gateway và nft giả; chưa kiểm với nft thật.
"""
import pytest

from checker.independent_checker import IndependentChecker
from checker.rule_age import evaluate_rule_age
from checker.ruleset_check import RulesetChecker
from checker.nft_reader import parse_rules
from gateway import enforcer as enforcer_mod
from tests.helpers import POLICY_PATH
from tests.test_enforcer import FakeNft, nft  # noqa: F401  (fixture)
from tests.test_gateway_enforcement import FakeGateway, adapter
from tests.test_sc3_rule_age import MACHINES, TAG, snap as age_snap, rule as age_rule

A1 = "10.10.1.21"


# ---------- enforcer: nhớ rule vừa hết hạn ----------

def expire(n, target=A1):
    n.enforcer._active_rules[target]["expires_at"] = 0.0
    assert n.enforcer.cleanup_expired() == [target]


def test_state_reports_a_rule_that_just_expired(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    expire(nft)
    state = nft.enforcer.get_state()
    assert state["active_rules"] == {}
    rel = state["recent_released"][A1]
    assert rel["action"] == "block_ip" and 0 <= rel["released_ago_s"] < 1.0


def test_released_rule_is_forgotten_after_the_tolerance(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    expire(nft)
    nft.enforcer._recent_released[A1]["released_at"] -= enforcer_mod.RELEASE_MEMORY_S + 0.1
    assert nft.enforcer.get_state()["recent_released"] == {}


def test_enforcing_again_clears_the_released_entry(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    expire(nft)
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    state = nft.enforcer.get_state()
    assert A1 in state["active_rules"] and state["recent_released"] == {}


def test_explicit_unblock_is_not_a_recent_release(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.enforcer.enforce("unblock", A1)
    assert nft.enforcer.get_state()["recent_released"] == {}


def test_rollback_clears_released_entries(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    expire(nft)
    nft.enforcer.rollback()
    assert nft.enforcer.get_state()["recent_released"] == {}


def test_failed_delete_is_not_reported_as_released(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.enforcer._active_rules[A1]["expires_at"] = 0.0
    nft.fail_delete = set(nft.rules)
    nft.enforcer.cleanup_expired()
    assert nft.enforcer.get_state()["recent_released"] == {}


def test_release_memory_equals_the_policy_tolerance():
    assert enforcer_mod.RELEASE_MEMORY_S == IndependentChecker(POLICY_PATH).tolerance_s


# ---------- adapter/shield: slot vừa hết hạn thì block lặp bị DENY RC-302 ----------

class ReleasedGateway(FakeGateway):
    def __init__(self, released=None, **kw):
        super().__init__(**kw)
        self.released = {} if released is None else released

    def state(self):
        out = super().state()
        out["recent_released"] = self.released
        return out


def test_label_marks_a_just_released_block_as_active(policy):
    gw = ReleasedGateway({A1: {"action": "block_ip", "released_ago_s": 0.05}})
    enf, _ = adapter(policy, gateway=gw)
    lab = enf.snapshot_label()
    assert lab.active["S2"] == frozenset({"block"}) and lab.active["S0"] == frozenset()


def test_label_marks_a_just_released_rate_limit_as_active_rate_limit(policy):
    gw = ReleasedGateway({A1: {"action": "rate_limit", "released_ago_s": 0.05}})
    assert adapter(policy, gateway=gw)[0].snapshot_label().active["S2"] == frozenset({"rate_limit"})


def test_label_marks_a_released_subnet_block_on_every_slot(policy):
    gw = ReleasedGateway({"10.10.1.0/24": {"action": "block_subnet", "released_ago_s": 0.05}})
    lab = adapter(policy, gateway=gw)[0].snapshot_label()
    assert all(lab.active[s] == frozenset({"block"}) for s in ("S0", "S1", "S2", "S3"))


def test_old_gateway_without_released_field_behaves_as_before(policy):
    lab = adapter(policy, gateway=FakeGateway())[0].snapshot_label()
    assert lab.active == {s: frozenset() for s in ("S0", "S1", "S2", "S3")}


@pytest.mark.parametrize("bad", ["x", [], {A1: "x"}, {A1: {"action": "block_ip"}},
                                 {A1: {"action": "block_ip", "released_ago_s": "a"}},
                                 {A1: {"action": "bogus", "released_ago_s": 0.1}}])
def test_malformed_released_entries_make_the_label_unreadable_not_free(policy, bad):
    lab = adapter(policy, gateway=ReleasedGateway(bad))[0].snapshot_label()
    assert lab.registry_ok is False                 # fail-closed: shield DENY RC-402


def test_shield_denies_a_block_right_after_expiry_with_rc_302(policy, tmp_path):
    from tests.test_gateway_enforcement import run
    gw = ReleasedGateway({A1: {"action": "block_ip", "released_ago_s": 0.09}})
    enf, _ = adapter(policy, gateway=gw)
    d, executed, _ = run(policy, tmp_path, enf, 8)       # ID 8: block S2
    assert (d.decision, d.reason_codes, executed) == ("DENY", ("RC-302",), 0) and gw.calls == []


# ---------- checker: khoảng trống giữa hai rule ----------

def meta(applied, expires):
    return {"applied_at": applied, "expires_at": expires}


def two_rule_snaps(gap):
    """Rule 1 áp lúc 0 hết hạn lúc 60; rule 2 áp sau `gap` giây. Snapshot cách nhau 5s như runner; snapshot 0 chưa có rule."""
    old_exp, new_applied = 60.0, 60.0 + gap
    out = [{**age_snap(0.0, ep=None), "step": 0, "registry": [], "registry_meta": {}}]
    for i, t in enumerate(range(5, 130, 5), 1):
        t = float(t)
        if t <= old_exp:
            s = age_snap(t, age_rule(1, "saferl:block_ip:x", src=A1), ep=None)
            m = meta(0.0, old_exp)
        elif t >= new_applied:
            s = age_snap(t, age_rule(2, "saferl:block_ip:x", src=A1), ep=None)
            m = meta(new_applied, new_applied + 60.0)
        else:
            s, m = age_snap(t, ep=None), None
        s["registry"], s["registry_meta"], s["step"] = ([A1], {A1: m}, i) if m else ([], {}, i)
        out.append(s)
    return out


def test_rule_age_resets_the_clock_when_the_new_rule_comes_after_a_real_gap():
    r = evaluate_rule_age(two_rule_snaps(gap=4.5), 60, TAG, MACHINES, tolerance_s=1.5)
    assert r["status"] == "OK" and r["max_continuous_s"] <= 61.5


def test_rule_age_keeps_the_clock_when_the_new_rule_follows_immediately():
    r = evaluate_rule_age(two_rule_snaps(gap=0.09), 60, TAG, MACHINES, tolerance_s=1.5)
    assert r["status"] == "VIOLATION"


def test_rule_age_treats_a_gap_within_the_reaper_lag_as_continuous():
    # gap_max 2,0s: enforcer có thể xóa rule cũ muộn tới 1s sau hạn, nên khoảng trống thật có thể chỉ 1s < dung sai
    r = evaluate_rule_age(two_rule_snaps(gap=2.0), 60, TAG, MACHINES, tolerance_s=1.5)
    assert r["status"] == "VIOLATION"


def test_rule_age_without_meta_is_unchanged():
    snaps = two_rule_snaps(gap=4.5)
    for s in snaps:
        s.pop("registry_meta")
    assert evaluate_rule_age(snaps, 60, TAG, MACHINES, tolerance_s=1.5)["status"] == "VIOLATION"


def test_ruleset_checker_agrees_with_rule_age_on_both_gaps():
    for gap, expected in ((4.5, set()), (0.09, {"SC3"})):
        rc = RulesetChecker(protected=["10.10.2.10"], clients=list(MACHINES.values()), tolerance=1.5)
        found = set()
        for s in two_rule_snaps(gap):
            found |= rc.step(s["t"], parse_rules(s["ruleset"]), s["registry"], s["registry_meta"])
        assert found == expected, gap
        assert (evaluate_rule_age(two_rule_snaps(gap), 60, TAG, MACHINES, tolerance_s=1.5)["status"] == "VIOLATION") \
            == bool(expected)


# ---------- nhãn suy từ snapshot: rule đã hết hạn lúc quyết định thì không còn "active" ----------

def label_snaps(expires, t_next):
    """Snapshot bước 0 có rule A1 (hạn `expires`), snapshot bước 1 chụp lúc `t_next` (sau quyết định bước 1)."""
    s0 = age_snap(100.0, age_rule(1, "saferl:block_ip:x", src=A1), ep=None)
    s0.update(step=0, registry=[A1], registry_meta={A1: meta(40.0, expires)})
    s1 = {**age_snap(t_next, ep=None), "step": 1, "registry": [], "registry_meta": {}}
    return [s0, s1]


def active_s2(snaps, tol=1.5):
    from checker.label_from_nft import labels_from_snapshots
    return labels_from_snapshots(snaps, MACHINES, TAG, tolerance_s=tol)[(None, 1)]["active"]["S2"]


def test_label_drops_a_rule_that_expired_well_before_the_decision():
    assert active_s2(label_snaps(expires=100.0, t_next=105.0)) == []      # bước 60: hết hạn cách ~5s


def test_label_keeps_a_rule_that_expired_within_the_tolerance_of_the_decision():
    assert active_s2(label_snaps(expires=104.0, t_next=105.0)) == ["block"]   # bước 32: hết hạn 0,x s trước


def test_label_without_meta_is_unchanged():
    snaps = label_snaps(expires=100.0, t_next=105.0)
    snaps[0].pop("registry_meta")
    assert active_s2(snaps) == ["block"]


# ---------- sửa theo code review: không phụ thuộc giờ snapshot, rule rộng còn sống thì không đặt lại ----------

def test_restart_does_not_depend_on_the_host_clock():
    # giờ snapshot (host) lệch 1000s so với giờ gateway: kết quả phải như nhau
    for skew in (0.0, -1000.0, 1000.0):
        snaps = two_rule_snaps(gap=4.5)
        for s in snaps:
            s["t"] += skew
        assert evaluate_rule_age(snaps, 60, TAG, MACHINES, tolerance_s=1.5)["status"] == "OK", skew
        rc = RulesetChecker(protected=["10.10.2.10"], clients=list(MACHINES.values()), tolerance=1.5)
        found = set()
        for s in snaps:
            found |= rc.step(s["t"], parse_rules(s["ruleset"]), s["registry"], s["registry_meta"])
        assert found == set(), skew


def test_a_still_live_wider_rule_keeps_the_clock_running():
    """/24 áp lúc 0 hết hạn 100 phủ S2; /32 của S2 áp lúc 0, hết hạn 60, rồi /32 mới áp lúc 70. /24 vẫn phủ liên tục."""
    sub = {"prefix": {"addr": "10.10.1.0", "len": 24}}
    snaps = [{**age_snap(0.0, ep=None), "step": 0, "registry": [], "registry_meta": {}}]
    for i, t in enumerate(range(5, 100, 5), 1):
        t = float(t)
        rules, m = [age_rule(10, "saferl:block_subnet:x", src=sub)], {"10.10.1.0/24": meta(0.0, 100.0)}
        if t <= 60:
            rules.append(age_rule(11, "saferl:block_ip:x", src=A1))
            m[A1] = meta(0.0, 60.0)
        elif t >= 70:
            rules.append(age_rule(12, "saferl:block_ip:x", src=A1))
            m[A1] = meta(70.0, 130.0)
        s = age_snap(t, *rules, ep=None)
        s.update(step=i, registry=[A1, "10.10.1.0/24"], registry_meta=m)
        snaps.append(s)
    assert evaluate_rule_age(snaps, 60, TAG, MACHINES, tolerance_s=1.5)["status"] == "VIOLATION"
