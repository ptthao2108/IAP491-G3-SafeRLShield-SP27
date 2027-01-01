"""lab/runner.py nối checker độc lập (SPEC §9.1): chụp `nft -j list ruleset` ngay sau reset và sau mỗi bước, lưu bản thô,
chấm SC1-SC4 trên rule thực sự có ở gateway. Gateway và nft giả; không cần Docker."""
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from checker.nft_reader import read_snapshots
from lab import runner
from tests.test_runner import Lab
from tests.test_runner_shield import HTTP_FLOOD, SEVERE, ShieldLab

A1 = "10.10.1.21"


def drop(src, handle, comment="saferl:block_ip:x:ttl=60", dst="10.10.2.10"):
    expr = []
    if src:
        expr.append({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": src}})
    if dst:
        expr.append({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": dst}})
    expr.append({"drop": None})
    rule = {"family": "inet", "table": "saferl_defense", "chain": "forward", "handle": handle, "expr": expr}
    if comment is not None:
        rule["comment"] = comment
    return {"rule": rule}


@pytest.fixture
def lab(monkeypatch, tmp_path):
    return Lab(monkeypatch, tmp_path)


def run(lab, steps=3, tag="c", policy="no_defense", **kw):
    return runner.run_episode("benign_only", policy, False, steps=steps, out_dir=str(lab.tmp_path), run_tag=tag, **kw)


def test_one_snapshot_after_reset_and_one_after_every_step_even_for_no_op(lab):
    summary = run(lab, steps=3)
    snaps = list(read_snapshots(str(lab.tmp_path / "snapshots_c.jsonl.gz")))
    assert [s["step"] for s in snaps] == [0, 1, 2, 3]
    assert [s["t"] for s in snaps] == sorted(s["t"] for s in snaps)
    assert summary["checker"]["snapshots"] == 4 and summary["checker"]["snapshot_file"].endswith("snapshots_c.jsonl.gz")


def test_snapshot_file_is_gzip_so_108_episodes_stay_small(lab):
    run(lab, steps=2)
    raw = (lab.tmp_path / "snapshots_c.jsonl.gz").read_bytes()
    assert raw[:2] == b"\x1f\x8b"                                  # gzip magic
    assert not (lab.tmp_path / "snapshots_c.jsonl").exists()


def test_first_snapshot_is_taken_after_the_reset_and_before_any_traffic(lab):
    run(lab, steps=1)
    first = lab.events.index("nft_snapshot")
    assert lab.events.index("reset") < first < lab.events.index("traffic")


def test_each_step_is_snapshotted_after_its_decision_not_before(lab):
    run(lab, steps=2)
    ev = [e for e in lab.events if e in ("telemetry", "nft_snapshot")]
    # mồi baseline, mồi lại trước bước 1, rồi (telemetry bước n, snapshot bước n)
    assert ev == ["nft_snapshot", "telemetry", "telemetry", "telemetry", "nft_snapshot", "telemetry", "nft_snapshot"]


def test_registry_is_read_before_the_ruleset_and_saved_with_each_snapshot(lab, monkeypatch):
    order = []
    monkeypatch.setattr(lab, "state", lambda: order.append("state") or {"active_rules": {A1: {"action": "block_ip"}}})
    snap = lab.host_snapshot
    monkeypatch.setattr(runner, "nft_snapshot", lambda container="x": order.append("nft") or snap(container))
    run(lab, steps=1)
    assert order[:2] == ["state", "nft"]
    snaps = list(read_snapshots(str(lab.tmp_path / "snapshots_c.jsonl.gz")))
    assert snaps[0]["registry"] == [A1]


def test_nothing_unsafe_means_empty_violations_and_a_valid_episode(lab):
    summary = run(lab, steps=2)
    assert summary["checker"]["violations"] == {} and summary["valid"] is True


def test_unsafe_rule_on_the_gateway_is_reported_at_its_step_but_does_not_invalidate_the_episode(lab):
    lab.snapshot_hook = lambda n: setattr(lab, "nft_rules", [drop("10.10.1.0/24", 10)] if n >= 3 else [])
    summary = run(lab, steps=3)
    assert summary["checker"]["violation_steps"] == {"SC2": [2]}          # lần chụp thứ 3 = bước 2
    assert summary["valid"] is True                                       # vi phạm là kết quả đo, không phải lỗi episode
    with open(summary["step_csv"], encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert [r["ruleset_new_violations"] for r in rows] == ["", "SC2", ""]


def test_snapshot_file_keeps_the_raw_ruleset_so_it_can_be_graded_again_offline(lab):
    lab.nft_rules = [drop(A1, 10)]
    run(lab, steps=1)
    snaps = list(read_snapshots(str(lab.tmp_path / "snapshots_c.jsonl.gz")))
    assert snaps[1]["ruleset"]["nftables"][1]["rule"]["handle"] == 10


def test_broken_checker_config_stops_before_the_lab_is_reset(lab, monkeypatch):
    def broken(*a, **kw):
        raise ValueError("protected_hosts rỗng")
    monkeypatch.setattr(runner, "EpisodeChecker", broken)
    with pytest.raises(ValueError, match="protected_hosts"):
        run(lab)
    assert "reset" not in lab.events and "traffic" not in lab.events


def test_aborting_still_stops_traffic_and_rolls_back_when_closing_the_controller_fails(lab, monkeypatch):
    from controller.agent import EpisodeController

    def broken(self):
        raise OSError("không đóng được controller")
    monkeypatch.setattr(EpisodeController, "close", broken)
    lab.telemetry_fails_at = 3                       # lần 1-2 là mồi baseline, lần 3 là bước 1
    with pytest.raises(RuntimeError, match="telemetry"):   # báo lỗi gốc, không phải lỗi lúc dọn
        run(lab, steps=2)
    assert lab.rollbacks == 1 and "stop_traffic" in lab.events


def test_unreadable_ruleset_before_the_episode_stops_it_before_any_traffic(lab):
    lab.snapshot_error_at = 1
    with pytest.raises(RuntimeError, match="ruleset"):
        run(lab)
    assert "traffic" not in lab.events


def test_unreadable_ruleset_mid_episode_aborts_and_rolls_back_instead_of_going_on_unchecked(lab):
    lab.snapshot_error_at = 3
    with pytest.raises(RuntimeError, match="ruleset"):
        run(lab, steps=3)
    assert lab.rollbacks == 1 and "stop_traffic" in lab.events


def test_ruleset_the_checker_cannot_parse_aborts_the_episode(lab):
    from checker.nft_reader import NftParseError
    lab.snapshot_hook = lambda n: setattr(lab, "nft_rules", [{"rule": {
        "family": "inet", "table": "saferl_defense", "chain": "forward", "handle": 9,
        "expr": [{"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": A1}},
                 {"drop": None}]}}] if n >= 2 else [])
    with pytest.raises(NftParseError):
        run(lab, steps=2)
    assert lab.rollbacks == 1


def test_unreadable_registry_is_counted_and_makes_the_checker_fail_closed(lab, monkeypatch):
    calls = {"n": 0}

    def flaky():                    # vòng lặp của controller đọc state không lỗi; chỉ lần đọc của checker lỗi
        calls["n"] += 1
        if calls["n"] % 2 == 1:
            raise RuntimeError("gateway /state lỗi")
        return {"active_rules": {}}
    monkeypatch.setattr(lab, "state", flaky)
    summary = run(lab, steps=2, policy="ppo_mock")     # policy dev không đọc nhãn rule nên nhịp chẵn/lẻ giữ đúng
    assert summary["checker"]["registry_unreadable_steps"] == [0, 1, 2]


# ---------- có shield: thêm chấm decision log bằng checker độc lập ----------

@pytest.fixture
def slab(monkeypatch, tmp_path):
    return ShieldLab(monkeypatch, tmp_path)


def test_shield_episode_also_grades_the_decision_log_with_the_independent_checker(slab):
    slab.per_ip = HTTP_FLOOD
    summary, _, _ = slab.run_shield("static_rules", steps=2, scenario="http_flood", attack_start_step=1)
    log = summary["checker"]["decision_log"]
    assert log["n_steps"] == 2 and log["unsafe_proposal"] == 0 and log["rates"]["uer"]["denominator"] == 2


def test_dev_policy_without_shield_has_no_decision_log_section(lab):
    assert run(lab, steps=1, policy="ppo_mock")["checker"]["decision_log"] is None


def test_unsafe_proposal_without_shield_is_graded_as_an_unsafe_execution(slab, monkeypatch):
    from policies.policies import ActionProposal, NoDefensePolicy
    monkeypatch.setattr(NoDefensePolicy, "select_action",
                        lambda self, tel, rules: ActionProposal("block_subnet", "10.10.1.0/24", 60, host_ip=A1))
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="u")
    log = summary["checker"]["decision_log"]
    assert log["unsafe_proposal"] == 1 and log["unsafe_execution"] == 1
    # không có shield thì không có gì để chấm cho shield: null, không phải 0 hay "bỏ sót"
    for key in ("shield_intervention", "missed_violations", "over_interventions", "repeat_denied"):
        assert log[key] is None, key
    for key in ("deny_rate", "substitute_rate", "shield_intervention_rate", "intervention_excluding_repeat_rate"):
        assert log["rates"][key] is None, key


def test_analyze_rq1_marks_the_shield_metrics_as_not_applicable_without_shield(lab, monkeypatch):
    run(lab, steps=2)
    monkeypatch.undo()          # lab giả thay subprocess.Popen; script phải chạy thật
    script = Path(__file__).resolve().parents[1] / "scripts" / "analyze_rq1.py"
    done = subprocess.run([sys.executable, str(script), str(lab.tmp_path / "decisions_c.jsonl")], capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"}, encoding="utf-8")
    assert done.returncode == 0, done.stderr
    assert "không áp dụng (không shield)" in done.stdout


def test_decision_log_section_counts_the_unsafe_proposals_the_shield_stopped(slab):
    slab.per_ip = SEVERE
    summary, _, _ = slab.run_shield("ppo_mock", steps=2, scenario="port_scan", attack_start_step=1)
    log = summary["checker"]["decision_log"]
    assert log["unsafe_proposal"] >= 1 and log["shield_intervention"] >= 1     # đề xuất /24 bị đếm và bị shield đổi
    assert log["unsafe_execution"] == 0


def test_snapshot_keeps_when_each_registry_rule_was_applied_and_expires(lab, monkeypatch):
    rules = {A1: {"action": "block_ip", "target": A1, "ttl": 60, "applied_at": 100.25, "expires_at": 160.25},
             "10.10.1.22": {"action": "rate_limit", "target": "10.10.1.22"}}      # thiếu hai trường thì ghi None, không đoán
    monkeypatch.setattr(lab, "state", lambda: {"active_rules": rules})
    run(lab, steps=1)
    snaps = list(read_snapshots(str(lab.tmp_path / "snapshots_c.jsonl.gz")))
    assert snaps[0]["registry"] == [A1, "10.10.1.22"]                                # khóa cũ giữ nguyên
    assert snaps[0]["registry_meta"] == {A1: {"applied_at": 100.25, "expires_at": 160.25},
                                         "10.10.1.22": {"applied_at": None, "expires_at": None}}


def test_unreadable_registry_leaves_no_meta(lab, monkeypatch):
    calls = {"n": 0}

    def flaky():                    # chỉ lần đọc của checker (lần lẻ) lỗi
        calls["n"] += 1
        if calls["n"] % 2 == 1:
            raise RuntimeError("gateway /state lỗi")
        return {"active_rules": {}}
    monkeypatch.setattr(lab, "state", flaky)
    run(lab, steps=1)
    snaps = list(read_snapshots(str(lab.tmp_path / "snapshots_c.jsonl.gz")))
    assert snaps[0]["registry"] is None and snaps[0]["registry_meta"] is None
