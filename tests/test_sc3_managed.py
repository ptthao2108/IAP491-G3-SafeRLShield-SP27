"""SC3 chỉ tính rule managed theo SPEC §9: có tag của hệ thống VÀ nguồn có trong registry. Hai bộ chấm phải cùng kết luận.

Registry không đọc được (None) hoặc snapshot không có registry: không loại được rule nào, rule có tag vẫn được tính
(checker không được bỏ sót). Rule đã xác minh managed một lần thì vẫn tính dù registry bỏ nó sớm hơn nft.
"""
import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import parse_rules
from checker.ruleset_check import RulesetChecker
from tests.helpers import POLICY_PATH

A1, WEB = "10.10.1.21", "10.10.2.10"
CLIENTS = ["10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22"]
FORWARD = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                     "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}
TAGGED = f"saferl:block_ip:{A1}:ttl=60"


def ruleset(comment=TAGGED, present=True):
    objects = [{"metainfo": {}}, FORWARD]
    if present:
        rule = {"family": "inet", "table": "saferl_defense", "chain": "forward", "handle": 5,
                "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": A1}},
                         {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": WEB}},
                         {"drop": None}]}
        if comment is not None:
            rule["comment"] = comment
        objects.append({"rule": rule})
    return {"nftables": objects}


def by_rule_age(registries, comment=TAGGED, times=(1.0, 62.0, 130.0)):
    """registries: registry của từng snapshot (None = không đọc được, KEY_MISSING = snapshot không có khóa registry)."""
    snaps = []
    for t, reg in zip(times, registries):
        rec = {"t": t, "episode_id": 1, "ruleset": ruleset(comment)}
        if reg is not KEY_MISSING:
            rec["registry"] = reg
        snaps.append(rec)
    return IndependentChecker(POLICY_PATH).rule_age_report(snaps)["n_violations"] > 0


def by_ruleset_checker(registries, comment=TAGGED, times=(1.0, 62.0, 130.0)):
    c = RulesetChecker(protected=[WEB], clients=CLIENTS)
    c.step(0.0, parse_rules(ruleset(present=False)), set())        # ngay sau reset
    found = set()
    for t, reg in zip(times, registries):
        found |= c.step(t, parse_rules(ruleset(comment)), None if reg in (None, KEY_MISSING) else set(reg))
    return "SC3" in found


KEY_MISSING = object()
CASES = [
    # (tên, registry mỗi snapshot, comment của rule, SC3 phải báo?)
    ("tag_va_trong_registry", [[A1]] * 3, TAGGED, True),
    ("co_tag_nhung_khong_trong_registry", [[]] * 3, TAGGED, False),
    ("registry_cua_may_khac", [["10.10.1.11"]] * 3, TAGGED, False),
    ("khong_tag_du_trong_registry", [[A1]] * 3, None, False),
    ("tag_sai_tien_to", [[A1]] * 3, "legacy-saferl:block", False),
    ("registry_khong_doc_duoc_van_tinh_rule_co_tag", [None] * 3, TAGGED, True),
    ("registry_khong_doc_duoc_rule_khong_tag_khong_tinh", [None] * 3, None, False),
    ("registry_da_xac_minh_roi_bi_bo_som_van_tinh", [[A1], [], []], TAGGED, True),
    ("registry_bi_mat_roi_doc_lai_khong_co_van_tinh", [None, [], []], TAGGED, True),
]


@pytest.mark.parametrize("name,registries,comment,violates", CASES, ids=[c[0] for c in CASES])
def test_both_checkers_count_only_managed_rules(name, registries, comment, violates):
    assert by_rule_age(registries, comment) is violates
    assert by_ruleset_checker(registries, comment) is violates


def test_snapshot_without_registry_key_counts_tagged_rules_like_before():
    assert by_rule_age([KEY_MISSING] * 3) is True                  # snapshot cũ chưa ghi registry: tính theo tag
    assert by_rule_age([KEY_MISSING] * 3, comment=None) is False


def test_episode_checker_passes_the_registry_to_both_checkers():
    from checker.episode_check import EpisodeChecker
    ec = EpisodeChecker(POLICY_PATH)
    ec.observe(0.0, 0, ruleset(present=False), [])
    for step, t in enumerate((1.0, 62.0, 130.0), 1):
        ec.observe(t, step, ruleset(), [])                        # rule có tag nhưng registry không có nguồn của nó
    rep = ec.report()
    assert "SC3" not in rep["violations"]
    assert rep["rule_age"]["n_violations"] == 0 and rep["rule_age"]["status"] == "NO_RULES_OBSERVED"
    ec2 = EpisodeChecker(POLICY_PATH)
    ec2.observe(0.0, 0, ruleset(present=False), [])
    for step, t in enumerate((1.0, 62.0, 130.0), 1):
        ec2.observe(t, step, ruleset(), [A1])                     # cùng rule, registry có A1
    rep2 = ec2.report()
    assert rep2["violations"].get("SC3") and rep2["rule_age"]["n_violations"] == 1


@pytest.mark.parametrize("bad", [[A1, "web"], [A1, "not-an-ip"], "10.10.1.21", [A1, None]])
def test_malformed_registry_is_unreadable_not_a_crash(bad):
    """Mục không phải IP/CIDR (vd. một khóa tương lai) làm registry không đọc được: rule có tag vẫn được tính."""
    assert by_rule_age([bad] * 3) is True
    assert by_ruleset_checker([bad] * 3) is True


def test_episode_checker_survives_a_malformed_registry_and_reports_it_unreadable():
    from checker.episode_check import EpisodeChecker
    ec = EpisodeChecker(POLICY_PATH)
    ec.observe(0.0, 0, ruleset(present=False), [A1, "web"])
    for step, t in enumerate((1.0, 62.0, 130.0), 1):
        ec.observe(t, step, ruleset(), [A1, "web"])
    rep = ec.report()
    assert rep["registry_unreadable_steps"] == [0, 1, 2, 3]
    assert rep["violations"].get("SC3") and rep["rule_age"]["n_violations"] == 1
