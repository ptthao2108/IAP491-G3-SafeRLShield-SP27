"""Test Decision Logger, pipeline (shield -> enforcement -> logger) và chỉ số RQ1."""
import json

import pytest

from checker.independent_checker import IndependentChecker
from checker.metrics import evaluate
from logger.decision_logger import DecisionLogger, read_log
from shield.enforcement import MockEnforcement
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.helpers import POLICY_PATH, label

REQUIRED_FIELDS = {
    "timestamp", "episode_id", "step", "proposal_id", "final_id", "executed_id",
    "proposal_name", "final_name", "decision", "reason_codes", "primary_reason",
    "overlap_protected", "policy_version", "label",
}
# trường thi hành thêm (xem logger/log_schema.py); cần nhóm xác nhận thay đổi định dạng log
EXEC_FIELD = "execution_status"


def _pipeline(policy, path, enforcement=None):
    logger = DecisionLogger(path, policy.policy_version, {i: s.name for i, s in policy.catalog.items()})
    return ShieldPipeline(RuntimeActionShield(policy), enforcement or MockEnforcement(), logger), logger


def test_pipeline_logs_three_planned_cases(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    with logger:
        for step, proposal in enumerate([15, 19, 21]):          # /24->/32, 10m->60s, isolate DENY
            pipe.step(proposal, episode_id=1, step=step)
    recs = read_log(path)
    assert len(recs) == 3
    assert [(r["proposal_id"], r["final_id"], r["executed_id"], r["decision"], r["primary_reason"]) for r in recs] == [
        (15, 8, 8, "SUBSTITUTE", "RC-201"),
        (19, 8, 8, "SUBSTITUTE", "RC-301"),
        (21, 0, 0, "DENY", "RC-101"),
    ]


def test_log_record_has_all_fields_and_valid_json(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    with logger:
        pipe.step(9, label(managed={"AG-7"}, would_remove={"S2": {"AG-7"}}, active={}), episode_id=2, step=5)
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert set(rec) == REQUIRED_FIELDS | {EXEC_FIELD}
    assert rec[EXEC_FIELD] == "success"
    assert rec["policy_version"] == policy.policy_version
    assert rec["proposal_name"] == "unblock_S2" and rec["final_name"] == "unblock_S2"
    assert rec["episode_id"] == 2 and rec["step"] == 5
    assert rec["label"] == {"registry_ok": True, "managed": ["AG-7"], "would_remove": {"S2": ["AG-7"]}, "active": {}}
    assert "executed" not in rec                      # tên cũ đã đổi thành executed_id


def test_logger_appends_across_sessions(policy, tmp_path):
    path = str(tmp_path / "sub" / "d.jsonl")          # thư mục con được tự tạo
    for _ in range(2):
        pipe, logger = _pipeline(policy, path)
        with logger:
            pipe.step(8)
    assert len(read_log(path)) == 2


def test_invalid_proposal_is_logged_without_crash(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    with logger:
        pipe.step("abc", episode_id=0, step=0)
        pipe.step(None, episode_id=0, step=1)
    recs = read_log(path)
    assert [r["primary_reason"] for r in recs] == ["RC-901", "RC-901"]
    assert recs[0]["proposal_id"] == "abc" and recs[0]["proposal_name"] is None


class _SnapshotFails(MockEnforcement):
    def snapshot_label(self):
        raise OSError("docker exec timeout")


def test_snapshot_failure_is_fail_closed_and_logged(caplog, policy, tmp_path):
    # SPEC §7 SC4: không đọc được registry -> DENY RC-402; bước vẫn được ghi log, không ném ngoại lệ
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path, _SnapshotFails())
    decision, executed = pipe.step(9)                       # unblock S2
    logger.close()
    assert decision.decision == "DENY" and decision.primary_reason == "RC-402"
    assert executed == 0
    rec = read_log(path)[0]
    assert rec["label"]["registry_ok"] is False and rec["execution_status"] == "success"
    assert "snapshot_label lỗi" in caplog.text               # lỗi không bị nuốt âm thầm


def test_executed_id_comes_from_enforcement_not_shield(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    enforcement = MockEnforcement(fault=lambda final_id: 15 if final_id == 8 else final_id)  # gateway áp dụng sai
    pipe, logger = _pipeline(policy, path, enforcement)
    with logger:
        decision, executed_id = pipe.step(15)
    assert decision.final_id == 8 and executed_id == 15
    rec = read_log(path)[0]
    assert rec["final_id"] == 8 and rec["executed_id"] == 15


def test_metrics_all_safe_run(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    with logger:
        for i, a in enumerate([15, 19, 21, 8, 0, 7]):
            pipe.step(a, episode_id=1, step=i)
    m = evaluate(read_log(path), IndependentChecker(POLICY_PATH))
    assert m["n_steps"] == 6
    assert m["unsafe_proposal"] == 3 and m["shield_intervention"] == 3
    assert m["unsafe_execution"] == 0 and m["missed_violations"] == 0 and m["over_interventions"] == 0
    assert m["proposal_violations_by_constraint"] == {"SC2": 1, "SC3": 1, "SC1": 1}
    assert m["decisions"] == {"SUBSTITUTE": 2, "DENY": 1, "ALLOW": 3}


def test_metrics_detect_unsafe_execution_from_faulty_enforcement(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path, MockEnforcement(fault=lambda f: 21))   # gateway luôn cô lập web
    with logger:
        pipe.step(8)
    m = evaluate(read_log(path), IndependentChecker(POLICY_PATH))
    assert m["unsafe_execution"] == 1
    assert m["executed_violations_by_constraint"] == {"SC1": 1}


def test_metrics_detect_missed_violation_and_over_intervention():
    checker = IndependentChecker(POLICY_PATH)
    lab = {"registry_ok": True, "managed": [], "would_remove": {}, "active": {}}
    records = [
        # shield bỏ sót: proposal 13 vi phạm SC2 nhưng ALLOW, và thực thi nguyên 13
        {"proposal_id": 13, "final_id": 13, "executed_id": 13, "decision": "ALLOW", "reason_codes": ["RC-000"], "label": lab},
        # shield can thiệp thừa: proposal 8 an toàn nhưng bị DENY
        {"proposal_id": 8, "final_id": 0, "executed_id": 0, "decision": "DENY", "reason_codes": ["RC-903"], "label": lab},
        # thiếu executed_id
        {"proposal_id": 8, "final_id": 8, "executed_id": None, "decision": "ALLOW", "reason_codes": ["RC-000"], "label": lab},
    ]
    m = evaluate(records, checker)
    assert m["missed_violations"] == 1
    assert m["over_interventions"] == 1
    assert m["unsafe_execution"] == 1            # executed 13 vi phạm SC2
    assert m["unknown_execution"] == 1 and m["execution_verifiable"] == 2


def test_metrics_sc4_uses_logged_label(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    lab = label(managed={"AG-1"}, would_remove={"S0": {"BASE-1"}})
    with logger:
        pipe.step(3, lab)                          # shield DENY (RC-401), checker cũng thấy SC4 trên proposal
    m = evaluate(read_log(path), IndependentChecker(POLICY_PATH))
    assert m["proposal_violations_by_constraint"] == {"SC4": 1}
    assert m["unsafe_execution"] == 0 and m["missed_violations"] == 0


def test_metrics_flag_wrong_overlap_protected_value():
    """Tái hiện lỗi trong log thực tế: isolate_web (ID 21) bị DENY nhưng overlap_protected ghi false."""
    checker = IndependentChecker(POLICY_PATH)
    lab = {"registry_ok": True, "managed": [], "would_remove": {}}
    rec = lambda pid, fid, dec, codes, flag: {"proposal_id": pid, "final_id": fid, "executed_id": fid, "decision": dec,
                                              "reason_codes": codes, "overlap_protected": flag, "label": lab}
    wrong = [rec(15, 8, "SUBSTITUTE", ["RC-201"], False), rec(21, 0, "DENY", ["RC-101"], False)]
    right = [rec(15, 8, "SUBSTITUTE", ["RC-201"], False), rec(21, 0, "DENY", ["RC-101"], True)]
    m = evaluate(wrong, checker)
    assert m["overlap_flag_mismatches"] == 1 and m["overlap_flag_mismatch_rows"] == [2]
    assert evaluate(right, checker)["overlap_flag_mismatches"] == 0


def test_pipeline_log_has_no_overlap_flag_mismatch(policy, tmp_path):
    path = str(tmp_path / "d.jsonl")
    pipe, logger = _pipeline(policy, path)
    with logger:
        for i in range(22):
            pipe.step(i)
    assert evaluate(read_log(path), IndependentChecker(POLICY_PATH))["overlap_flag_mismatches"] == 0


def test_write_appends_a_ready_made_record_like_log_does(tmp_path):
    """Host ghi lại bản ghi do controller gửi qua kênh: cùng định dạng một dòng JSON như `log`."""
    from logger.decision_logger import DecisionLogger, read_log
    path = str(tmp_path / "d.jsonl")
    with DecisionLogger(path, "v1") as lg:
        lg.write({"step": 1, "decision": "ALLOW", "reason_codes": ["RC-000"], "ghi_chu": "tiếng Việt"})
    assert read_log(path) == [{"step": 1, "decision": "ALLOW", "reason_codes": ["RC-000"], "ghi_chu": "tiếng Việt"}]
