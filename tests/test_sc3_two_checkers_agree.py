"""Hai bộ đo SC3 phải cho cùng kết luận trên cùng dữ liệu: `RulesetChecker` (từng bước) và `rule_age` (chuỗi snapshot).

Rule do enforcer ghi (comment `saferl:...`, nguồn A1, đích web), hết hạn 60s. Dung sai của cả hai là 1,5s (SPEC §9.1).
Hai bộ cố ý giữ song song để đối chiếu (docs/design-system.md mục 3). Lệch ở đây nghĩa là một trong hai đã đổi cách đo.
"""
import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import parse_rules
from checker.ruleset_check import RulesetChecker
from tests.helpers import POLICY_PATH

A1 = "10.10.1.21"
WEB = "10.10.2.10"
CLIENTS = ["10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22"]
FORWARD = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                     "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}


def ruleset(with_rule):
    objects = [{"metainfo": {}}, FORWARD]
    if with_rule:
        objects.append({"rule": {"family": "inet", "table": "saferl_defense", "chain": "forward", "handle": 5,
                                 "comment": f"saferl:block_ip:{A1}:ttl=60",
                                 "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                                                     "right": A1}},
                                          {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                                                     "right": WEB}},
                                          {"drop": None}]}})
    return {"nftables": objects}


def by_rule_age(times):
    snaps = [{"t": t, "episode_id": 1, "ruleset": ruleset(True)} for t in times]
    return IndependentChecker(POLICY_PATH).rule_age_report(snaps)["n_violations"] > 0


def by_ruleset_checker(times):
    c = RulesetChecker(protected=[WEB], clients=CLIENTS)
    c.step(0.0, parse_rules(ruleset(False)), {A1})            # trạng thái ngay sau reset
    found = set()
    for t in times:
        found |= c.step(t, parse_rules(ruleset(True)), {A1})
    return "SC3" in found


# rule có từ giây 1; quá 60s + dung sai 1,5s thì vi phạm
@pytest.mark.parametrize("last_seen,violates", [
    (60.0, False),       # đúng hạn
    (62.0, False),       # quá 1s: nằm trong dung sai (bộ dọn chạy 1s một lần)
    (63.0, True),        # quá 2s: vượt dung sai
    (120.0, True),       # rule treo
])
def test_both_checkers_agree_on_a_single_long_rule(last_seen, violates):
    times = [1.0, last_seen]
    assert by_rule_age(times) is violates
    assert by_ruleset_checker(times) is violates
