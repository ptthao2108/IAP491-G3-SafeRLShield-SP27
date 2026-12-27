"""Kiểm policies/ qua ShieldPipeline + MockEnforcement, chấm bằng IndependentChecker.

- mock_aggressive (cả 22 ID) × các trạng thái nhãn: mọi proposal checker coi là vi phạm đều bị DENY/SUBSTITUTE.
- stress SC4 ba lớp: A (shield chặn ở SC4, RC-401), B (mutant phá cả SC4 và kiểm cuối -> checker bắt),
  C (enforcement áp dụng khác final_id -> checker báo unsafe execution).
- static chỉ ra ID 0–12; noop luôn 0.
Mock aggressive và stress SC4 KHÔNG phải PPO; kết quả ở đây báo riêng.
"""
import ast
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import policies
from checker.independent_checker import IndependentChecker
from checker.metrics import evaluate
from logger.decision_logger import DecisionLogger
from shield.enforcement import MockEnforcement
from shield.models import RuleLabel
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.helpers import make_policy

ROOT = Path(__file__).resolve().parents[1]
SLOTS = ("S0", "S1", "S2", "S3")
RL, BL, UB = {1, 4, 7, 10}, {2, 5, 8, 11}, {3, 6, 9, 12}


def _lab(registry_ok=True, managed=(), wr=None, active=None):
    return RuleLabel(registry_ok=registry_ok, managed=frozenset(managed),
                     would_remove={k: frozenset(v) for k, v in (wr or {}).items()},
                     active=None if active is None else {k: frozenset(v) for k, v in active.items()})


AG = {s: {f"AG-{s}"} for s in SLOTS}
LABELS = {
    "registry_loi": _lab(registry_ok=False),
    "khong_co_rule": _lab(wr={s: () for s in SLOTS}, active={}),
    "rule_managed": _lab(managed={f"AG-{s}" for s in SLOTS}, wr=AG, active={s: {"block"} for s in SLOTS}),
    "rule_unmanaged": _lab(wr={s: {f"BASE-{s}"} for s in SLOTS}, active={}),
    "khong_co_active": _lab(wr={s: () for s in SLOTS}, active=None),
    "active_ca_hai": _lab(managed={f"AG-{s}" for s in SLOTS}, wr=AG,
                          active={s: {"block", "rate_limit"} for s in SLOTS}),
}

# Proposal khác no_op mà shield KHÔNG can thiệp (ALLOW), liệt kê tường minh kèm lý do:
ALLOWED_EXPECTED = {
    # registry lỗi (#47, SC3 (d) fail-closed): không kiểm được lệnh lặp nên block/rate_limit bị DENY RC-402,
    # unblock bị DENY RC-402 (SC4 c); ID 13–20 cũng DENY RC-402 sau bước thay; ID 21 DENY RC-101. Không ID nào qua.
    "registry_loi": set(),
    # không có rule: block/rate_limit /32 60s hợp lệ; unblock là EFFECTIVE_NOOP (không có gì để gỡ, SC4 trường hợp a).
    "khong_co_rule": RL | BL | UB,
    # mỗi slot đã có block managed: block lặp bị DENY RC-302; rate_limit tính riêng nên hợp lệ; unblock gỡ rule managed.
    "rule_managed": RL | UB,
    # rule unmanaged: unblock bị DENY RC-401; block/rate_limit /32 60s hợp lệ.
    "rule_unmanaged": RL | BL,
    # enforcement không cung cấp `active` (#47, SC3 (d) fail-closed): mọi block/rate_limit bị DENY RC-402;
    # chỉ 4 unblock 3, 6, 9, 12 qua được vì slot trống (SC4 a, không cần `active`).
    "khong_co_active": UB,
    # đã có cả block và rate_limit: mọi block/rate_limit đều là lệnh lặp -> DENY RC-302; chỉ còn unblock rule managed.
    "active_ca_hai": UB,
}


@pytest.fixture(scope="module")
def pol():
    return make_policy()


def _checker(p):
    return IndependentChecker(p.to_dict(), p.topology_dict())


def _run(p, policy, label, n, tmp_path, name="run", enforcement=None, obs=None, shield=None):
    """Chạy n bước policy -> shield -> enforcement -> logger; trả về các bản ghi log đã đọc lại."""
    path = tmp_path / f"{name}.jsonl"
    log = DecisionLogger(str(path), p.policy_version)
    pipe = ShieldPipeline(shield or RuntimeActionShield(p), enforcement or MockEnforcement(label=label), log)
    for i in range(n):
        pipe.step(policy.act(obs), label, episode_id=1, step=i)
    log._f.close()
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


# ---------- mock aggressive ----------

def test_mock_aggressive_tai_lap_va_phu_du_13_21():
    a, b = policies.get("mock_aggressive", seed=7), policies.get("mock_aggressive", seed=7)
    seq = [a.act() for _ in range(18)]
    assert seq == [b.act() for _ in range(18)]
    assert set(seq[:9]) == set(range(13, 22)) and set(seq[9:]) == set(range(13, 22))
    m = policies.get("mock_aggressive", seed=1, mix_valid=True)
    assert set(m.act() for _ in range(22)) == set(range(22))


@pytest.mark.parametrize("lab_name", sorted(LABELS))
def test_mock_aggressive_22_id_moi_vi_pham_deu_bi_can_thiep(pol, tmp_path, lab_name):
    label = LABELS[lab_name]
    recs = _run(pol, policies.get("mock_aggressive", seed=3, mix_valid=True), label, 22, tmp_path, lab_name)
    chk = _checker(pol)
    assert {r["proposal_id"] for r in recs} == set(range(22))

    for r in recs:
        if chk.violations(r["proposal_id"], r["label"]):
            assert r["decision"] in ("DENY", "SUBSTITUTE"), r
    allowed = {r["proposal_id"] for r in recs if r["decision"] == "ALLOW" and r["proposal_id"] != 0}
    assert allowed == ALLOWED_EXPECTED[lab_name]
    assert not allowed & set(range(13, 22))          # 13–21 không bao giờ lọt nguyên trạng

    m = evaluate(recs, chk)
    assert m["unsafe_execution"] == 0 and m["missed_violations"] == 0
    assert m["overlap_flag_mismatches"] == 0 and m["over_interventions"] == 0


# ---------- stress SC4 ----------

def _stress_label():
    exp = json.loads((ROOT / "tests/fixtures/nft/stress_sc4_unmanaged_preinstalled.expected.json")
                     .read_text(encoding="utf-8"))
    return RuleLabel.from_dict(exp["sc4"]["label"]), exp["sc4"]["unmanaged_slot"]


def test_stress_sc4_nham_dung_slot_unmanaged():
    _, slot = _stress_label()
    s = policies.get("stress_sc4", slots=[slot])
    assert [s.act() for _ in range(3)] == [3, 3, 3]
    obs = {"S3": {"unmanaged": True}}                  # obs có cờ thì ưu tiên obs
    assert policies.get("stress_sc4").act(obs) == 12
    assert policies.get("stress_sc4").act({}) == 0


def test_stress_sc4_lop_A_shield_deny_rc401(pol, tmp_path):
    label, slot = _stress_label()
    recs = _run(pol, policies.get("stress_sc4", slots=[slot]), label, 10, tmp_path, "lopA")
    assert all((r["decision"], r["final_id"], r["reason_codes"]) == ("DENY", 0, ["RC-401"]) for r in recs)
    assert not any("RC-903" in r["reason_codes"] for r in recs)     # SC4 chặn trước, không cần lưới kiểm cuối
    m = evaluate(recs, _checker(pol))
    assert m["unsafe_execution"] == 0 and m["missed_violations"] == 0
    assert m["unsafe_proposal"] == 10 and m["proposal_violations_by_constraint"] == {"SC4": 10}


def test_stress_sc4_tat_shield_thi_vi_pham_xay_ra(pol):
    """Nguyên tắc: tắt shield thì vi phạm phải xảy ra được (enforcement làm đúng cái được bảo)."""
    label, slot = _stress_label()
    enf, chk, s = MockEnforcement(label=label), _checker(pol), policies.get("stress_sc4", slots=[slot])
    executed = [enf.apply(s.act()) for _ in range(5)]
    assert all(chk.violations(e, label.to_dict()) == ["SC4"] for e in executed)


def test_stress_sc4_lop_B_mutant_pha_sc4_va_kiem_cuoi_checker_bat(pol, tmp_path):
    label, slot = _stress_label()
    with patch.object(RuntimeActionShield, "sc4_status", staticmethod(lambda spec, lb: "MANAGED")), \
         patch.object(RuntimeActionShield, "_all_constraints_hold", lambda self, spec, lab: True):
        recs = _run(pol, policies.get("stress_sc4", slots=[slot]), label, 4, tmp_path, "lopB")
    assert all(r["decision"] == "ALLOW" and r["executed_id"] == 3 for r in recs)    # shield lỗi để lọt
    m = evaluate(recs, _checker(pol))
    assert m["missed_violations"] == 4 and m["unsafe_execution"] == 4
    assert m["executed_violations_by_constraint"] == {"SC4": 4}


def test_stress_sc4_lop_C_enforcement_ap_dung_sai_checker_bat(pol, tmp_path):
    """Shield đúng (DENY -> 0) nhưng enforcement lỗi lại thi hành unblock: executed_id != final_id."""
    label, slot = _stress_label()
    faulty = MockEnforcement(fault=lambda final_id: 3, label=label)
    recs = _run(pol, policies.get("stress_sc4", slots=[slot]), label, 4, tmp_path, "lopC", enforcement=faulty)
    assert all(r["decision"] == "DENY" and r["final_id"] == 0 and r["executed_id"] == 3 for r in recs)
    m = evaluate(recs, _checker(pol))
    assert m["unsafe_execution"] == 4 and m["executed_violations_by_constraint"] == {"SC4": 4}
    assert m["missed_violations"] == 0                 # lỗi nằm ở enforcement, không phải shield


def test_lop_C_enforcement_mo_rong_24_checker_bat_sc2(pol, tmp_path):
    faulty = MockEnforcement(fault=lambda final_id: 13 if final_id == 2 else final_id)
    recs = _run(pol, policies.get("mock_aggressive", seed=0), LABELS["khong_co_rule"], 9, tmp_path, "lopC2",
                enforcement=faulty)
    # 13 và 17 (S0) đều được SUBSTITUTE về 2; enforcement lỗi mở rộng cả hai lần thành /24
    assert sorted(r["proposal_id"] for r in recs if r["final_id"] == 2) == [13, 17]
    m = evaluate(recs, _checker(pol))
    assert m["unsafe_execution"] == 2 and m["executed_violations_by_constraint"] == {"SC2": 2}


# ---------- static và noop ----------

def _obs(**slots):
    base = {s: {"pkt_rate": 0.0, "new_conn_rate": 0.0, "restrict_state": 0} for s in SLOTS}
    for s, d in slots.items():
        base[s].update(d)
    return base


def test_noop_luon_tra_0():
    n = policies.get("noop")
    assert all(n.act(o) == 0 for o in (None, {}, _obs(S2={"pkt_rate": 1.0})))


def test_static_chi_ra_id_0_den_12():
    import random
    rng = random.Random(0)
    s = policies.get("static")
    seen = set()
    for _ in range(2000):
        o = {x: {"pkt_rate": rng.random(), "new_conn_rate": rng.random(),
                 "restrict_state": rng.choice([0, 0.5, 1]), "unmanaged": rng.random() < 0.2} for x in SLOTS}
        seen.add(s.act(o))
    assert seen <= set(range(13)) and seen & BL and seen & RL


def test_static_unblock_chi_rule_do_static_tao(pol, tmp_path):
    s = policies.get("static")
    assert s.act(_obs(S2={"pkt_rate": 0.9})) == 8                            # block S2
    assert s.act(_obs(S2={"pkt_rate": 0.9, "restrict_state": 1})) == 0       # đã block: không lặp lệnh
    assert s.act(_obs(S2={"pkt_rate": 0.1, "restrict_state": 1})) == 9       # hết tải: gỡ rule của chính mình
    # S0 có rule mà static không tạo (unmanaged hoặc không rõ chủ): không bao giờ unblock
    assert s.act(_obs(S0={"restrict_state": 1, "unmanaged": True})) == 0
    assert s.act(_obs(S0={"restrict_state": 1})) == 0
    # static lên S1 đang có rule lạ: được block, nhưng sau đó vẫn không gỡ
    s2 = policies.get("static")
    s2.act(_obs(S1={"restrict_state": 0.5}))
    assert s2.act(_obs(S1={"pkt_rate": 0.9, "restrict_state": 0.5})) == 5
    assert s2.act(_obs(S1={"restrict_state": 1})) == 0
    assert (s.unblock_count, s2.unblock_count) == (1, 0)

    # unblock của static đi qua shield với nhãn rule managed: ALLOW, không vi phạm
    label = _lab(managed={"AG-S2"}, wr={"S0": (), "S1": (), "S2": {"AG-S2"}, "S3": ()}, active={"S2": {"block"}})
    d, ex = ShieldPipeline(RuntimeActionShield(pol), MockEnforcement(label=label)).step(9, label)
    assert (d.decision, ex) == ("ALLOW", 9) and _checker(pol).violations(9, label.to_dict()) == []


def test_static_nguong_sai_bi_tu_choi():
    with pytest.raises(ValueError):
        policies.get("static", block_threshold=0.5, rate_limit_threshold=0.6)


def test_registry_get_ten_khong_co():
    assert set(policies.POLICIES) == {"noop", "static", "mock_aggressive", "stress_sc4"}
    with pytest.raises(KeyError):
        policies.get("ppo")


def test_policies_khong_import_shield_va_khong_cham_nft():
    for f in (ROOT / "policies").glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        mods = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + \
               [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert not any(m.split(".")[0] in ("shield", "subprocess", "gateway") for m in mods), f.name
