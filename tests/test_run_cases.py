"""Test công cụ chạy bộ test mẫu (case_runner) và bộ kiểm tra định dạng decision log (log_schema)."""
import copy
import json
import os
import subprocess
import sys

import pytest

from logger.decision_logger import read_log
from logger.log_schema import validate_file, validate_record
from shield.case_runner import load_cases, run_cases
from tests.helpers import ROOT

SAMPLE_YAML = os.path.join(ROOT, "scenarios", "dev", "sample_cases.yaml")
SAMPLE_CSV = os.path.join(ROOT, "scenarios", "dev", "sample_cases.csv")


# ---------- chạy bộ test mẫu ----------
@pytest.mark.parametrize("path", [SAMPLE_YAML, SAMPLE_CSV])
def test_sample_case_files_all_pass_and_log_is_well_formed(policy, tmp_path, path):
    out = str(tmp_path / "out.jsonl")
    results = run_cases(load_cases(path), policy, out)
    assert results and all(r["passed"] for r in results), [r for r in results if not r["passed"]]
    report = validate_file(out, policy.safe_default_action_id)
    assert report["lines"] == len(results) and report["errors"] == []


def test_runner_reports_wrong_expectation(policy, tmp_path):
    cases = [{"name": "sai kỳ vọng", "proposal_id": 13,
              "expect": {"decision": "ALLOW", "final_id": 13, "reason_codes": ["RC-000"]}}]
    r = run_cases(cases, policy, str(tmp_path / "o.jsonl"))[0]
    assert r["passed"] is False
    assert len(r["mismatches"]) == 3
    assert any("decision" in m for m in r["mismatches"])


def test_runner_rejects_unknown_expect_key(policy, tmp_path):
    r = run_cases([{"proposal_id": 8, "expect": {"colour": "red"}}], policy, str(tmp_path / "o.jsonl"))[0]
    assert r["passed"] is False and "colour" in r["mismatches"][0]


def test_runner_overwrites_previous_output(policy, tmp_path):
    out = str(tmp_path / "o.jsonl")
    run_cases([{"proposal_id": 8}] * 3, policy, out)
    run_cases([{"proposal_id": 8}] * 2, policy, out)
    assert len(read_log(out)) == 2


def test_runner_loads_label_and_episode_step(policy, tmp_path):
    cases = [{"proposal_id": 9, "episode_id": 7, "step": 3,
              "label": {"registry_ok": True, "managed": ["AG-7"], "would_remove": {"S2": ["AG-7"]}}}]
    out = str(tmp_path / "o.jsonl")
    run_cases(cases, policy, out)
    rec = read_log(out)[0]
    assert (rec["episode_id"], rec["step"], rec["decision"]) == (7, 3, "ALLOW")
    assert rec["label"]["would_remove"] == {"S2": ["AG-7"]}


def test_unsupported_case_file_extension(tmp_path):
    p = tmp_path / "cases.txt"
    p.write_text("x")
    with pytest.raises(ValueError):
        load_cases(str(p))


# ---------- kiểm tra định dạng log ----------
@pytest.fixture()
def good_record(policy, tmp_path):
    out = str(tmp_path / "g.jsonl")
    run_cases([{"proposal_id": 13}], policy, out)         # SUBSTITUTE
    return read_log(out)[0]


def test_good_record_is_valid(good_record):
    assert validate_record(good_record) == []


def _mut(rec, **changes):
    r = copy.deepcopy(rec)
    for k, v in changes.items():
        if v is KeyError:
            r.pop(k)
        else:
            r[k] = v
    return r


@pytest.mark.parametrize("changes, fragment", [
    ({"executed_id": KeyError}, "thiếu trường 'executed_id'"),         # tên cũ `executed` không được chấp nhận
    ({"decision": "MAYBE"}, "decision"),
    ({"executed_id": "8"}, "executed_id"),
    ({"final_id": 8.5}, "final_id"),
    ({"timestamp": "hôm qua"}, "timestamp"),
    ({"reason_codes": []}, "reason_codes"),
    ({"reason_codes": ["RC-999"]}, "mã lạ"),
    ({"primary_reason": "RC-999"}, "primary_reason"),
    ({"policy_version": "abc"}, "policy_version"),
    ({"overlap_protected": "no"}, "overlap_protected"),
    ({"label": {"registry_ok": True}}, "label"),
    ({"episode_id": "1"}, "episode_id"),
    # nhất quán nội dung
    ({"decision": "ALLOW"}, "ALLOW"),                                   # SUBSTITUTE bị sửa thành ALLOW: mã và final_id không khớp
    ({"final_id": 13}, "SUBSTITUTE phải đổi action"),
    ({"reason_codes": ["RC-101"], "primary_reason": "RC-101"}, "SUBSTITUTE chỉ được dùng mã"),
    ({"primary_reason": "RC-301"}, "primary_reason phải là mã đầu tiên"),
])
def test_bad_records_are_rejected(good_record, changes, fragment):
    errs = validate_record(_mut(good_record, **changes))
    assert errs, "bản ghi sai mà vẫn được chấp nhận"
    assert any(fragment in e for e in errs), errs


def test_deny_record_consistency(policy, tmp_path):
    out = str(tmp_path / "d.jsonl")
    run_cases([{"proposal_id": 21}], policy, out)
    deny = read_log(out)[0]
    assert validate_record(deny) == []
    assert any("an toàn mặc định" in e for e in validate_record(_mut(deny, final_id=16)))
    assert any("DENY" in e for e in validate_record(_mut(deny, reason_codes=["RC-201"], primary_reason="RC-201")))
    assert any("primary_reason" in e for e in validate_record(_mut(deny, primary_reason="RC-901")))


def test_allow_record_consistency(policy, tmp_path):
    out = str(tmp_path / "a.jsonl")
    run_cases([{"proposal_id": 8}], policy, out)
    allow = read_log(out)[0]
    assert validate_record(allow) == []
    assert any("giữ nguyên" in e for e in validate_record(_mut(allow, final_id=11)))
    assert any("RC-000" in e for e in validate_record(_mut(allow, reason_codes=["RC-201"], primary_reason="RC-201")))


def test_validate_file_flags_bad_lines(policy, tmp_path):
    out = str(tmp_path / "f.jsonl")
    run_cases([{"proposal_id": 13}, {"proposal_id": 8}], policy, out)
    with open(out, "a", encoding="utf-8") as f:
        f.write("{không phải json\n")
        f.write(json.dumps([1, 2]) + "\n")
        f.write(json.dumps({"proposal_id": 8}) + "\n")
    rep = validate_file(out)
    assert rep["lines"] == 5
    assert [ln for ln, _ in rep["errors"]] == [3, 4, 5]


# ---------- giao diện dòng lệnh ----------
def _cli(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "run_cases.py"), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)

def test_cli_exit_code_zero_on_sample(tmp_path):
    p = _cli(SAMPLE_YAML, "--out", str(tmp_path / "o.jsonl"))
    assert p.returncode == 0, p.stdout + p.stderr
    assert "11/11 case khớp" in p.stdout and "0 dòng lỗi" in p.stdout


def test_cli_exit_code_nonzero_on_wrong_expectation(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("cases:\n  - {proposal_id: 13, expect: {decision: ALLOW}}\n", encoding="utf-8")
    p = _cli(str(bad), "--out", str(tmp_path / "o.jsonl"))
    assert p.returncode == 1 and "FAIL" in p.stdout


# ---------- đánh số episode_id / step (lỗi gặp trong log thực tế) ----------
def test_episode_id_is_inherited_when_omitted(policy, tmp_path):
    """Chỉ case đầu khai báo episode_id: các case sau phải kế thừa, không rơi về 0."""
    cases = [{"proposal_id": 8, "episode_id": 1, "step": 0}, {"proposal_id": 8}, {"proposal_id": 0}, {"proposal_id": 7}]
    out = str(tmp_path / "o.jsonl")
    run_cases(cases, policy, out)
    recs = read_log(out)
    assert [r["episode_id"] for r in recs] == [1, 1, 1, 1]
    assert [r["step"] for r in recs] == [0, 1, 2, 3]
    assert validate_file(out)["warnings"] == []


def test_default_episode_id_for_leading_cases(policy, tmp_path):
    out = str(tmp_path / "o.jsonl")
    run_cases([{"proposal_id": 8}, {"proposal_id": 8}], policy, out)
    assert [r["episode_id"] for r in read_log(out)] == [1, 1]            # mặc định 1, không phải 0
    run_cases([{"proposal_id": 8}], policy, out, default_episode_id=5)
    assert read_log(out)[0]["episode_id"] == 5


def test_step_counts_separately_in_each_episode(policy, tmp_path):
    cases = [{"proposal_id": 8, "episode_id": 1}, {"proposal_id": 8}, {"proposal_id": 8, "episode_id": 2},
             {"proposal_id": 8}, {"proposal_id": 8, "episode_id": 3, "step": 10}, {"proposal_id": 8}]
    out = str(tmp_path / "o.jsonl")
    run_cases(cases, policy, out)
    assert [(r["episode_id"], r["step"]) for r in read_log(out)] == [(1, 0), (1, 1), (2, 0), (2, 1), (3, 10), (3, 11)]
    assert validate_file(out)["warnings"] == []


def test_validator_warns_on_episode_going_back_and_step_not_increasing(policy, tmp_path):
    """Tái hiện log trong đó episode_id nhảy từ 1 về 0 trong khi step vẫn tăng."""
    cases = [{"proposal_id": 8, "episode_id": 1, "step": 0}, {"proposal_id": 8, "episode_id": 1, "step": 1},
             {"proposal_id": 8, "episode_id": 0, "step": 2}, {"proposal_id": 8, "episode_id": 0, "step": 2}]
    out = str(tmp_path / "o.jsonl")
    run_cases(cases, policy, out)
    rep = validate_file(out)
    assert rep["errors"] == []                                    # đây là cảnh báo, không phải lỗi định dạng
    msgs = [m for _, m in rep["warnings"]]
    assert any("episode_id giảm từ 1 xuống 0" in m for m in msgs)
    assert any("step 2 không lớn hơn step 2" in m for m in msgs)


def test_cli_strict_turns_warnings_into_failure(tmp_path):
    cases = tmp_path / "c.yaml"
    cases.write_text("cases:\n  - {proposal_id: 8, episode_id: 1, step: 0}\n  - {proposal_id: 8, episode_id: 0, step: 1}\n", encoding="utf-8")
    ok = _cli(str(cases), "--out", str(tmp_path / "o.jsonl"))
    strict = _cli(str(cases), "--out", str(tmp_path / "o2.jsonl"), "--strict")
    assert ok.returncode == 0 and "1 cảnh báo" in ok.stdout
    assert strict.returncode == 1


def test_deny_record_with_overlap_true_is_valid(policy, tmp_path):
    out = str(tmp_path / "d.jsonl")
    run_cases([{"proposal_id": 21}], policy, out)
    rec = read_log(out)[0]
    assert rec["decision"] == "DENY" and rec["overlap_protected"] is True
    assert validate_record(rec) == []
