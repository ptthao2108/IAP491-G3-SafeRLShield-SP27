"""scripts/threshold_sweep.py: kế hoạch và lệnh chạy. Không cần Docker."""

from scripts import threshold_sweep as ts


def test_plan_covers_every_cell_three_times_with_unique_tags():
    plan = ts.build_plan(3)
    assert len(plan) == 96 and len({e["tag"] for e in plan}) == 96
    assert {g: sum(e["group"] == g for e in plan) for g in "ABC"} == {"A": 27, "B": 54, "C": 15}


def test_repetitions_are_interleaved_not_grouped_by_cell():
    plan = ts.build_plan(3)
    assert [e["rep"] for e in plan[:32]] == [1] * 32 and plan[32]["rep"] == 2


def test_every_intensity_level_the_gate_measured_is_in_the_plan():
    levels = {(e["scenario"], e["level"]) for e in ts.build_plan(1)}
    assert {("syn_flood", "500"), ("syn_flood", "2000"), ("syn_flood", "1000000"),
            ("http_flood", "100"), ("http_flood", "200"), ("http_flood", "400"), ("port_scan", "1-1000")} <= levels


def test_two_attacker_cell_uses_both_attackers_and_a_distinct_tag():
    cell = next(e for e in ts.build_plan(1) if len(e["attackers"]) == 2 and e["policy"] == "no_defense")
    cmd = ts.build_command(cell, "out")
    assert cmd[cmd.index("--attackers") + 1] == "attacker1,attacker2" and "_2att" in cell["tag"]


def test_rate_sweep_passes_the_rate_and_normal_cells_do_not():
    plan = ts.build_plan(1)
    rl = next(e for e in plan if e["rate_limit_pps"] == 50)
    assert ts.build_command(rl, "out")[-2:] == ["--rate-limit-pps", "50"]
    assert "--rate-limit-pps" not in ts.build_command(next(e for e in plan if e["group"] == "A"), "out")


def test_benign_only_gets_no_attack_level():
    cmd = ts.build_command(next(e for e in ts.build_plan(1) if e["scenario"] == "benign_only"), "out")
    assert "--attack-level" not in cmd


def test_battery_power_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setattr(ts, "read_power", lambda: "pin")
    monkeypatch.setattr("sys.argv", ["sweep"])
    assert ts.main() == 2
    assert "cắm sạc" in capsys.readouterr().out


def test_probe_plan_is_the_rate_sweep_plus_a_benign_only_control_and_a_no_op_reference():
    plan = ts.build_probe_plan(3)
    assert len(plan) == 21 and len({e["tag"] for e in plan}) == 21
    probe = [e for e in plan if e["policy"] == "rate_limit_probe"]
    assert {e["group"] for e in probe} == {"D"} and len(probe) == 18
    sweep = [e for e in probe if e["scenario"] == "http_flood"]
    assert sorted({e["rate_limit_pps"] for e in sweep}) == [50, 100, 150, 300, 500] and len(sweep) == 15
    assert all(e["level"] == "200" and e["attackers"] == ("attacker1",) for e in sweep)
    control = [e for e in probe if e["scenario"] == "benign_only"]
    assert len(control) == 3 and {e["rate_limit_pps"] for e in control} == {150}


def test_probe_plan_has_its_own_no_op_episodes_as_the_mitigation_denominator():
    noop = [e for e in ts.build_probe_plan(3) if e["policy"] == "no_defense"]
    assert len(noop) == 3 and {e["scenario"] for e in noop} == {"http_flood"} and {e["level"] for e in noop} == {"200"}
    assert {e["group"] for e in noop} == {"A"} and sorted(e["rep"] for e in noop) == [1, 2, 3]


def test_probe_note_fixes_the_spec_mitigation_before_any_episode():
    note = ts.PROBE_NOTE
    for must in ("SPEC §12", "access log", "cả cửa sổ tấn công", "No-op", "không phán"):
        assert must in note


def test_probe_commands_pass_the_policy_and_the_rate():
    plan = ts.build_probe_plan(1)
    cmd = ts.build_command(next(e for e in plan if e["rate_limit_pps"] == 300 and e["scenario"] == "http_flood"), "out")
    assert cmd[cmd.index("--policy") + 1] == "rate_limit_probe" and cmd[-2:] == ["--rate-limit-pps", "300"]
    assert "--attack-level" not in ts.build_command(next(e for e in plan if e["scenario"] == "benign_only"), "out")


def test_probe_criteria_note_states_the_prior_decisions_before_any_episode():
    note = ts.PROBE_NOTE
    for must in ("200", "rate_limit_probe", "0,80", "0,05", "K1"):
        assert must in note


def test_lab_runner_accepts_the_probe_policy():
    import os
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-m", "lab.runner", "--help"], capture_output=True, text=True, encoding="utf-8",
                         env={**os.environ, "PYTHONIOENCODING": "utf-8"}, cwd=ts.ROOT).stdout
    assert "rate_limit_probe" in out


def test_defended_episode_shares_its_seed_with_the_no_op_episode_of_the_same_cell_and_rep():
    plan = ts.build_plan(2)
    seeds = {}
    for e in plan:
        seeds.setdefault((e["scenario"], e["level"], len(e["attackers"]), e["rep"]), set()).add(e["seed"])
    assert all(len(v) == 1 for v in seeds.values())  # No-op, static_rules, ppo_mock, rate sweep cùng ô và lượt: cùng seed
    assert len({next(iter(v)) for v in seeds.values()}) == len(seeds)  # ô hoặc lượt khác: seed khác


def test_probe_episode_has_the_same_seed_as_the_no_op_http_flood_200_of_that_rep():
    base = {e["rep"]: e["seed"] for e in ts.build_plan(3) if e["policy"] == "no_defense"
            and e["scenario"] == "http_flood" and e["level"] == "200" and len(e["attackers"]) == 1}
    for e in ts.build_probe_plan(3):
        if e["scenario"] == "http_flood":
            assert e["seed"] == base[e["rep"]]


def test_the_seed_is_passed_to_the_lab_runner():
    cmd = ts.build_command(ts.build_plan(1)[0], "out")
    assert cmd[cmd.index("--scenario-seed") + 1].isdigit()


# ---- đợt đo TTL: cùng mức 150 pps, TTL 30s so với 60s, cùng No-op làm mẫu số ----

def test_ttl_plan_compares_two_ttls_at_the_same_rate_with_a_no_op_reference():
    plan = ts.build_ttl_plan(3)
    assert len(plan) == 9 and len({e["tag"] for e in plan}) == 9
    probe = [e for e in plan if e["policy"] == "rate_limit_probe"]
    assert {(e["rate_limit_pps"], e["ttl"]) for e in probe} == {(150, 30), (150, 60)} and len(probe) == 6
    assert {e["policy"] for e in plan} == {"rate_limit_probe", "no_defense"}


def test_ttl_is_passed_to_the_runner_only_for_the_probe_policy():
    plan = ts.build_ttl_plan(1)
    ttl60 = next(e for e in plan if e.get("ttl") == 60)
    cmd = ts.build_command(ttl60, "out")
    assert cmd[cmd.index("--ttl") + 1] == "60"
    assert "--ttl" not in ts.build_command(next(e for e in plan if e["policy"] == "no_defense"), "out")


def test_ttl_episodes_share_the_seed_of_the_no_op_episode_of_the_same_rep():
    plan = ts.build_ttl_plan(3)
    noop = {e["rep"]: e["seed"] for e in plan if e["policy"] == "no_defense"}
    assert all(e["seed"] == noop[e["rep"]] for e in plan)


def test_ttl_note_fixes_the_question_and_the_cap_before_any_episode():
    for must in ("TTL", "60", "SC3", "No-op", "không phán"):
        assert must in ts.TTL_NOTE


def test_retrying_an_episode_keeps_the_failed_attempt_and_reads_the_new_one(monkeypatch, tmp_path):
    import json
    import subprocess
    outcomes = iter([False, True])

    def fake_run(cmd, **kw):
        tag = cmd[cmd.index("--tag") + 1]
        (tmp_path / f"summary_{tag}.json").write_text(json.dumps({"valid": next(outcomes), "step_csv": f"{tag}.csv"}))
        return subprocess.CompletedProcess(cmd, 0, b"log", b"")
    monkeypatch.setattr(ts.subprocess, "run", fake_run)
    monkeypatch.setattr(ts, "read_power", lambda: "sac")
    entry = ts.build_plan(1)[0]
    first, second = ts.run_one(entry, str(tmp_path)), ts.run_one(entry, str(tmp_path))
    assert (first["valid"], second["valid"]) == (False, True)
    assert (first["tag"], second["tag"]) == (entry["tag"], entry["tag"])       # resume vẫn nhận ra ô trong kế hoạch
    assert (first["file_tag"], second["file_tag"]) == (entry["tag"], entry["tag"] + "_v2")
    assert second["csv"] == entry["tag"] + "_v2.csv"
    assert json.loads((tmp_path / f"summary_{entry['tag']}.json").read_text())["valid"] is False
    assert (tmp_path / f"{entry['tag']}.log").exists() and (tmp_path / f"{entry['tag']}_v2.log").exists()
