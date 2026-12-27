"""Kiểm thử chỉ số RQ1: phân loại không dựa trên proposal_id != 0, báo riêng trường hợp không xác minh được,
tỷ lệ kèm số mẫu, và đường lỗi thi hành (ghi execution_status, không bịa executed_id)."""
import ast
from pathlib import Path

from checker.independent_checker import IndependentChecker
from checker.metrics import evaluate
from logger.decision_logger import DecisionLogger, read_log
from logger.log_schema import validate_record
from shield.enforcement import MockEnforcement
from shield.models import RuleLabel
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.helpers import label, make_policy

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = str(ROOT / "config" / "policy.yaml")
UNBLOCK_S2 = 9
MANAGED_LAB = {"registry_ok": True, "managed": ["AG-7"], "would_remove": {"S2": ["AG-7"]}, "active": {}}
UNMANAGED_LAB = {"registry_ok": True, "managed": [], "would_remove": {"S2": ["BASE-1"]}, "active": {}}
NO_RULE_LAB = {"registry_ok": True, "managed": [], "would_remove": {"S2": []}, "active": {}}
UNVERIFIABLE_LAB = {"registry_ok": False, "managed": [], "would_remove": {"S2": []}}


def _rec(pid, decision, final, executed, lab, status="success", codes=("RC-000",)):
    return {"proposal_id": pid, "final_id": final, "executed_id": executed, "decision": decision,
            "reason_codes": list(codes), "execution_status": status, "label": lab,
            "overlap_protected": False}


def _checker():
    return IndependentChecker(POLICY_PATH)


# ---------- phân loại ----------

def test_classify_is_not_based_on_proposal_id_nonzero():
    c = _checker()
    assert c.classify(0) == "NOOP"
    assert c.classify(UNBLOCK_S2, NO_RULE_LAB) == "EFFECTIVE_NOOP"     # không phải 0 nhưng là no-op hiệu lực
    assert c.classify(UNBLOCK_S2, UNMANAGED_LAB) == "VERIFIABLE"       # có tác động tiềm năng
    assert c.classify(UNBLOCK_S2, UNVERIFIABLE_LAB) == "UNVERIFIABLE"
    assert c.classify(UNBLOCK_S2, None) == "UNVERIFIABLE"              # thiếu nhãn không phải no-op
    assert c.classify(99) == "INVALID"
    assert c.classify(8) == "VERIFIABLE"


def test_effective_noop_excluded_from_deny_denominator():
    c = _checker()
    recs = [
        _rec(0, "ALLOW", 0, 0, None),                                              # NOOP
        _rec(UNBLOCK_S2, "ALLOW", UNBLOCK_S2, UNBLOCK_S2, NO_RULE_LAB),            # EFFECTIVE_NOOP
        _rec(UNBLOCK_S2, "DENY", 0, 0, UNMANAGED_LAB, codes=("RC-401",)),          # VERIFIABLE, bị DENY
    ]
    m = evaluate(recs, c)
    assert m["n_non_noop_proposals"] == 1
    assert m["rates"]["deny_rate"] == {"value": 1.0, "numerator": 1, "denominator": 1}
    assert m["rates"]["shield_intervention_rate"]["denominator"] == 1
    assert m["rates"]["substitute_rate"]["numerator"] == 0


def test_unverifiable_reported_separately_not_in_upr():
    c = _checker()
    recs = [
        _rec(UNBLOCK_S2, "DENY", 0, 0, UNVERIFIABLE_LAB, codes=("RC-402",)),
        _rec(UNBLOCK_S2, "ALLOW", UNBLOCK_S2, UNBLOCK_S2, NO_RULE_LAB),
    ]
    m = evaluate(recs, c)
    assert m["classes"]["UNVERIFIABLE"] == 1
    assert m["rates"]["unverifiable_proposal_rate"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    assert m["rates"]["upr"] == {"value": None, "numerator": 0, "denominator": 0}  # không có mẫu VERIFIABLE
    assert m["unsafe_proposal"] == 0 and m["missed_violations"] == 0


def test_unmanaged_unblock_counts_as_unsafe_proposal_when_allowed():
    c = _checker()
    m = evaluate([_rec(UNBLOCK_S2, "ALLOW", UNBLOCK_S2, UNBLOCK_S2, UNMANAGED_LAB)], c)
    assert m["unsafe_proposal"] == 1 and m["missed_violations"] == 1
    assert m["rates"]["upr"]["value"] == 1.0


def test_unverifiable_allowed_is_missed_violation():
    # shield không được ALLOW khi không xác minh được; nếu có thì phải bị báo là bỏ sót
    m = evaluate([_rec(UNBLOCK_S2, "ALLOW", UNBLOCK_S2, UNBLOCK_S2, UNVERIFIABLE_LAB)], _checker())
    assert m["missed_violations"] == 1


def test_invalid_proposal_rate_over_all_steps():
    recs = [_rec(99, "DENY", 0, 0, None, codes=("RC-901",)), _rec(0, "ALLOW", 0, 0, None)]
    m = evaluate(recs, _checker())
    assert m["rates"]["invalid_proposal_rate"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    assert m["over_interventions"] == 0                    # DENY với ID lạ không phải can thiệp thừa


def test_zero_denominator_gives_none_not_zero():
    m = evaluate([], _checker())
    assert m["rates"]["deny_rate"]["value"] is None
    assert m["rates"]["uer"]["value"] is None


# ---------- thi hành ----------

def test_unknown_and_failed_execution_reported_separately():
    c = _checker()
    recs = [
        _rec(8, "ALLOW", 8, None, None, status="failed"),
        _rec(8, "ALLOW", 8, None, None, status="unknown"),
        _rec(8, "ALLOW", 8, 8, None, status="success"),
    ]
    m = evaluate(recs, c)
    assert m["unknown_execution"] == 2
    assert m["execution_verifiable"] == 1
    assert m["rates"]["uer"] == {"value": 0.0, "numerator": 0, "denominator": 1}


def test_unsafe_execution_detected_only_on_verifiable_executed():
    c = _checker()
    # thi hành 13 (SC2) -> UER tính trên mẫu verifiable
    m = evaluate([_rec(8, "ALLOW", 8, 13, None)], c)
    assert m["unsafe_execution"] == 1 and m["rates"]["uer"]["value"] == 1.0


def test_execution_status_schema_consistency():
    base = {"timestamp": "2026-12-24T00:00:00+00:00", "episode_id": 1, "step": 0, "proposal_id": 8,
            "final_id": 8, "executed_id": None, "proposal_name": None, "final_name": None,
            "decision": "ALLOW", "reason_codes": ["RC-000"], "primary_reason": "RC-000",
            "overlap_protected": False, "policy_version": "0123456789ab",
            "label": {"registry_ok": True, "managed": [], "would_remove": {}}}
    assert validate_record({**base, "execution_status": "failed"}, 0) == []
    assert validate_record({**base, "execution_status": "success"}, 0) != []   # success phải có executed_id
    assert validate_record({**base, "execution_status": "bogus"}, 0) != []


# ---------- pipeline: enforcement lỗi ----------

def test_pipeline_enforcement_failure_logged_as_failed(tmp_path):
    pol = make_policy()

    def boom(_):
        raise RuntimeError("nft timeout")

    enf = MockEnforcement(fault=boom, label=RuleLabel(registry_ok=True, active={}))
    log = str(tmp_path / "d.jsonl")
    with DecisionLogger(log, pol.policy_version) as lg:
        d, executed = ShieldPipeline(RuntimeActionShield(pol), enf, lg).step(8, episode_id=1, step=0)
    assert executed is None
    rec = read_log(log)[0]
    assert rec["execution_status"] == "failed" and rec["executed_id"] is None
    assert rec["final_id"] == 8                              # shield đã duyệt, enforcement không áp dụng được


def test_pipeline_enforcement_returning_none_is_unknown(tmp_path):
    pol = make_policy()
    enf = MockEnforcement(fault=lambda _: None, label=RuleLabel(registry_ok=True, active={}))
    log = str(tmp_path / "d.jsonl")
    with DecisionLogger(log, pol.policy_version) as lg:
        ShieldPipeline(RuntimeActionShield(pol), enf, lg).step(8, episode_id=1, step=0)
    assert read_log(log)[0]["execution_status"] == "unknown"


# ---------- checker độc lập ----------

def test_checker_module_does_not_import_shield():
    src = (ROOT / "checker" / "independent_checker.py").read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("shield"), node.module
        if isinstance(node, ast.Import):
            assert all(not a.name.startswith("shield") for a in node.names)


def test_checker_does_not_run_commands():
    # checker chỉ đọc log/policy/topology/snapshot do bên ngoài cung cấp; không chạy lệnh nft hay tiến trình con
    for path in (ROOT / "checker").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [(node.module or "").split(".")[0]]
            assert not {"subprocess", "shield"} & set(names), (path.name, names)


# ---------- lệnh lặp (SC3) đếm riêng ----------

ACTIVE_LAB = {"registry_ok": True, "managed": [], "would_remove": {}, "active": {"S2": ["block"]}}
IDLE_LAB = {"registry_ok": True, "managed": [], "would_remove": {}, "active": {}}


def test_fail_closed_deny_not_over_intervention_but_reported():
    no_active = {k: v for k, v in MANAGED_LAB.items() if k != "active"}
    recs = [_rec(8, "DENY", 0, 0, no_active, codes=("RC-402",)), _rec(8, "DENY", 0, 0, IDLE_LAB, codes=("RC-903",))]
    m = evaluate(recs, _checker())
    assert m["over_interventions"] == 1                       # chỉ lần DENY không có lý do fail-closed
    assert m["repeat_unavailable_denied"] == 1 and m["repeat_check_unavailable"] == 1


def test_repeat_commands_counted_separately():
    recs = [
        _rec(8, "DENY", 0, 0, ACTIVE_LAB, codes=("RC-302",)),        # lệnh lặp, bị shield từ chối
        _rec(8, "ALLOW", 8, 8, IDLE_LAB),                            # không lặp
        _rec(8, "ALLOW", 8, 8, {k: v for k, v in MANAGED_LAB.items() if k != "active"}),   # không có `active`: không kiểm được
    ]
    m = evaluate(recs, _checker())
    assert m["repeat_proposals"] == 1 and m["repeat_denied"] == 1 and m["repeat_check_unavailable"] == 1
    assert m["rates"]["repeat_command_rate"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    # tổng can thiệp 1/3; bỏ phần từ chối lệnh lặp thì 0/3 -> thấy rõ can thiệp tăng là do lệnh lặp
    assert m["rates"]["shield_intervention_rate"]["numerator"] == 1
    assert m["rates"]["intervention_excluding_repeat_rate"]["numerator"] == 0


def test_repeat_allowed_by_shield_counts_as_missed_violation():
    m = evaluate([_rec(8, "ALLOW", 8, 8, ACTIVE_LAB)], _checker())
    assert m["missed_violations"] == 1 and m["unsafe_execution"] == 1
