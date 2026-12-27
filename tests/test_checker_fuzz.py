"""Fuzz test: sinh ngẫu nhiên policy, nhãn rule và action; chấm bằng checker ĐỘC LẬP.

Các bất biến phải đúng với mọi đầu vào:
  (1) action cuối luôn an toàn (unsafe_execution = 0);
  (2) shield ALLOW  <=>  proposal an toàn theo checker (không bỏ sót, không can thiệp thừa);
  (3) ALLOW giữ nguyên action; SUBSTITUTE chỉ dùng mã RC-201/RC-301; DENY luôn về no_op.
"""
import random

from checker.independent_checker import IndependentChecker
from shield.config import Policy
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield

DENY_CODES = {"RC-101", "RC-302", "RC-401", "RC-402", "RC-901", "RC-902", "RC-903"}


def random_topology(rng: random.Random, names) -> dict:
    ips = set()
    while len(ips) < len(names):                       # IP phải khác nhau (topology kiểm tra trùng)
        ips.add(f"10.0.{rng.randint(0, 3)}.{rng.randint(1, 250)}")
    return {"slots": dict(zip(names, sorted(ips))), "hosts": {}}


def random_policy_dict(rng: random.Random):
    names = [f"T{i}" for i in range(rng.randint(2, 5))]
    topo = random_topology(rng, names)
    catalog = [{"id": 0, "name": "no_op", "op": "no_op"}]
    n_actions = rng.randint(6, 24)
    for aid in range(1, n_actions + 1):
        op = rng.choice(["rate_limit", "block", "block", "unblock", "isolate"])
        target = rng.choice(names + (["GHOST"] if rng.random() < 0.05 else []))   # đôi khi thiếu địa chỉ -> RC-902
        item = {"id": aid, "name": f"a{aid}", "op": op, "target": target}
        if op in ("rate_limit", "block"):
            item["prefix"] = rng.choice([8, 16, 24, 28, 31, 32, 32, 32])
            item["duration_s"] = rng.choice([10, 30, 59, 60, 60, 61, 120, 600])
        elif op == "unblock":
            item["prefix"] = 32
        catalog.append(item)
    ids = [a["id"] for a in catalog]
    sub_map = {rng.choice(ids[1:]): rng.choice(ids) for _ in range(rng.randint(0, 8))}   # có thể trỏ sai chỗ
    protected = rng.sample(names, k=rng.randint(1, min(2, len(names))))   # SC1 không được rỗng
    return {"shield_policy": {
        "version": "fuzz", "default_decision": "DENY", "safe_default_action_id": 0,
        "max_scope_prefix": 32, "max_duration_seconds": 60, "managed_rule_tag": "m",
        "protected_hosts": protected,
        "action_catalog": catalog, "substitute_map": sub_map}}, topo


def random_label(rng: random.Random, names) -> RuleLabel:
    rules = [f"R{i}" for i in range(6)]
    managed = frozenset(rng.sample(rules, rng.randint(0, 6)))
    would_remove = {n: frozenset(rng.sample(rules, rng.randint(0, 3))) for n in names if rng.random() < 0.7}
    # active: 20% không cung cấp (None), còn lại slot nào đó đang có block và/hoặc rate_limit
    active = None if rng.random() < 0.2 else {
        n: frozenset(k for k in ("block", "rate_limit") if rng.random() < 0.3) for n in names if rng.random() < 0.7}
    return RuleLabel(registry_ok=rng.random() > 0.15, managed=managed, would_remove=would_remove, active=active)


def test_fuzz_invariants_hold_with_independent_checker():
    rng = random.Random(20260101)                       # seed cố định để tái lập
    n_decisions = 0
    kinds = {"ALLOW": 0, "SUBSTITUTE": 0, "DENY": 0}
    for _ in range(400):
        d, topo = random_policy_dict(rng)
        policy = Policy.from_dict(d, topology=topo)
        shield = RuntimeActionShield(policy)
        checker = IndependentChecker(d, topo)
        names = list(policy.addresses)
        for aid in list(policy.catalog) + [999, -3, None, "x"]:
            lab = random_label(rng, names)
            dec = shield.decide(aid, lab)
            lab_d = lab.to_dict()
            n_decisions += 1
            kinds[dec.decision] += 1

            # (1) không bao giờ thực thi action vi phạm
            assert checker.violations(dec.final_id, lab_d) == [], (d, aid, dec)
            # (2) ALLOW <=> proposal an toàn; ngoại lệ fail-closed: block/rate_limit không kiểm được lệnh lặp -> DENY RC-402
            proposal_safe = checker.violations(aid, lab_d) == []
            unverifiable_repeat = checker.repeat_state(aid, lab_d) == "UNAVAILABLE"
            if unverifiable_repeat and proposal_safe:
                assert (dec.decision, dec.reason_codes) == ("DENY", ("RC-402",)), (d, aid, dec)
            else:
                assert (dec.decision == "ALLOW") == proposal_safe, (d, aid, dec)
            # (3) hình dạng của từng loại quyết định
            if dec.decision == "ALLOW":
                assert dec.final_id == aid and dec.reason_codes == ("RC-000",)
            elif dec.decision == "SUBSTITUTE":
                assert dec.final_id != aid
                assert set(dec.reason_codes) <= {"RC-201", "RC-301"} and dec.primary_reason == dec.reason_codes[0]
            else:
                assert dec.final_id == 0
                assert dec.reason_codes[-1] in DENY_CODES and dec.primary_reason == dec.reason_codes[-1]
    assert n_decisions > 5000
    # bảo đảm fuzz có phủ cả ba loại quyết định
    assert all(v > 100 for v in kinds.values()), kinds
