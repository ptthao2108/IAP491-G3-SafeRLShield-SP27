"""Nhóm "Tái lập" của decision log (SPEC §8): scenario, method, model_id, train_seed, scenario_seed, commit, dt_actual, decision_ms."""
import pytest

from logger.decision_logger import DecisionLogger, read_log
from logger.log_schema import REPRODUCIBILITY_FIELDS, validate_record
from shield.models import Decision
from tests.test_runner_shield import ShieldLab, slab  # noqa: F401  (fixture)

RUN = {"scenario": "http_flood", "method": "ppo_mock+shield", "model_id": None, "train_seed": None,
       "scenario_seed": 7, "commit": "abc1234"}


def _allow():
    return Decision(proposal_id=0, final_id=0, decision="ALLOW", reason_codes=("RC-000",), primary_reason="RC-000",
                    overlap_protected=False)


def _record(tmp_path, **kw):
    with DecisionLogger(str(tmp_path / "d.jsonl"), "0123456789ab", run_info=RUN) as lg:
        lg.log(_allow(), executed_id=0, episode_id=None, step=2, execution_status="success", **kw)
    return read_log(str(tmp_path / "d.jsonl"))[0]


def test_fields_are_the_eight_of_spec_section_8():
    assert REPRODUCIBILITY_FIELDS == ("scenario", "method", "model_id", "train_seed", "scenario_seed", "commit",
                                      "dt_actual", "decision_ms")


def test_logger_adds_run_info_and_per_step_timings_to_every_record(tmp_path):
    rec = _record(tmp_path, extra={"dt_actual": 5.01, "decision_ms": 1.5})
    assert {k: rec[k] for k in REPRODUCIBILITY_FIELDS} == {**RUN, "dt_actual": 5.01, "decision_ms": 1.5}


def test_write_of_a_ready_made_record_also_gets_run_info_but_keeps_its_own_values(tmp_path):
    with DecisionLogger(str(tmp_path / "d.jsonl"), "0123456789ab", run_info=RUN) as lg:
        lg.write({"step": 1, "scenario": "port_scan"})
    rec = read_log(str(tmp_path / "d.jsonl"))[0]
    assert rec["scenario"] == "port_scan" and rec["method"] == "ppo_mock+shield" and rec["scenario_seed"] == 7


def test_without_run_info_records_stay_as_before(tmp_path):
    with DecisionLogger(str(tmp_path / "d.jsonl"), "0123456789ab") as lg:
        lg.log(_allow(), executed_id=0, step=1)
    assert not set(REPRODUCIBILITY_FIELDS) & set(read_log(str(tmp_path / "d.jsonl"))[0])


def test_validate_requires_the_group_only_when_asked(tmp_path):
    rec = _record(tmp_path, extra={"dt_actual": None, "decision_ms": 1.0})
    stripped = {k: v for k, v in rec.items() if k not in REPRODUCIBILITY_FIELDS}
    assert validate_record(stripped) == []
    errs = validate_record(stripped, require_reproducibility=True)
    assert {f for f in REPRODUCIBILITY_FIELDS if any(f in e for e in errs)} == set(REPRODUCIBILITY_FIELDS)
    assert validate_record(rec, require_reproducibility=True) == []


@pytest.mark.parametrize("field,bad", [
    ("scenario", 3), ("method", None), ("model_id", 5), ("train_seed", "1"), ("scenario_seed", 1.5), ("scenario_seed", True),
    ("commit", 12), ("dt_actual", "5"), ("dt_actual", -1.0), ("decision_ms", True), ("decision_ms", -0.1),
])
def test_validate_rejects_wrong_types_even_when_not_required(tmp_path, field, bad):
    rec = _record(tmp_path, extra={"dt_actual": 5.0, "decision_ms": 1.0})
    assert validate_record(rec) == []
    errs = validate_record({**rec, field: bad})
    assert any(field in e for e in errs), errs


def test_lab_runner_logs_the_group_on_every_decision(slab):
    _, rows, log = slab.run_shield("ppo_mock", steps=3, scenario="http_flood", scenario_seed=7, attack_start_step=1, commit="abc1234")
    assert len(log) == 3
    for rec in log:
        assert validate_record(rec, require_reproducibility=True) == [], rec
        assert (rec["scenario"], rec["method"], rec["scenario_seed"]) == ("http_flood", "ppo_mock+shield", 7)
        assert rec["model_id"] is None and rec["train_seed"] is None
        assert rec["commit"] == "abc1234"
        assert rec["decision_ms"] >= 0
    assert log[0]["dt_actual"] is None and all(r["dt_actual"] >= 0 for r in log[1:])


def test_current_commit_is_a_full_hash_with_optional_dirty_mark_or_none():
    from lab import runner
    import re
    assert re.fullmatch(r"[0-9a-f]{40}(\+dirty)?", runner.current_commit() or "0" * 40)


def test_a_null_in_a_record_does_not_wipe_the_run_level_value(tmp_path):
    with DecisionLogger(str(tmp_path / "d.jsonl"), "0123456789ab", run_info=RUN) as lg:
        lg.write({"step": 1, "commit": None, "scenario": None, "scenario_seed": None})
    rec = read_log(str(tmp_path / "d.jsonl"))[0]
    assert (rec["commit"], rec["scenario"], rec["scenario_seed"]) == ("abc1234", "http_flood", 7)


def test_current_commit_marks_new_untracked_source_but_not_results_or_claude(tmp_path):
    import subprocess
    from lab.runner import current_commit
    git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True,
                                    capture_output=True)
    git("init", "-q")
    (tmp_path / "a.py").write_text("x = 1\n")
    git("add", "a.py")
    git("commit", "-q", "-m", "m")
    clean = current_commit(str(tmp_path))
    assert clean and not clean.endswith("+dirty")
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "out.csv").write_text("1\n")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "n.md").write_text("n\n")
    assert current_commit(str(tmp_path)) == clean                 # đầu ra và ghi chú cục bộ không làm bẩn
    (tmp_path / "new_module.py").write_text("y = 2\n")
    assert current_commit(str(tmp_path)) == clean + "+dirty"       # mã nguồn mới chưa theo dõi thì có
