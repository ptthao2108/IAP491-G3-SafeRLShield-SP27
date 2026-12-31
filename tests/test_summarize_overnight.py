"""scripts/summarize_overnight.py: đếm đủ host benign đã chạy. Không cần Docker."""

import csv
import json
import sys

from scripts import summarize_overnight as so


def write_run(path, tag, hosts, by_host):
    summary = {
        "locust": {"p95_latency_ms": 40}, "scenario_seed": 20000, "attackers": ["attacker1"],
        "attack_exit_codes_by_attacker": {}, "web_requests_by_host": {"attacker1": 0, "attacker2": 0, **by_host},
        "web_requests_attackers": 100, "valid": True, "final_rollback_ok": True, "steps": 1,
        "reset_s": {"total": 1.0}, "max_step_elapsed_s": 5.0,
    }
    if hosts:
        summary["locust_by_host"] = {h: {} for h in hosts}
    (path / f"summary_{tag}.json").write_text(json.dumps(summary), encoding="utf-8")
    with open(path / f"episode_{tag}.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["health_ok", "health_latency_ms", "attack_active"])
        w.writeheader()
        w.writerow({"health_ok": 1, "health_latency_ms": 10, "attack_active": 1})


def run(monkeypatch, capsys, path):
    monkeypatch.setattr(sys, "argv", ["x", "--dir", str(path)])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **kw: None, raising=False)
    assert so.main() == 0
    return capsys.readouterr().out


BOTH = ("benign1", "benign2")


def test_requests_of_every_benign_host_that_ran_are_counted(tmp_path, monkeypatch, capsys):
    write_run(tmp_path, "a3s_r1", BOTH, {"benign1": 100, "benign2": 100})
    write_run(tmp_path, "n20000_r1", BOTH, {"benign1": 90, "benign2": 70})
    out = run(monkeypatch, capsys, tmp_path)
    assert "request benign (benign1+benign2) benign-only: trung bình 200.0" in out
    assert "noop_even: trung bình 160.0, mất 20.00 %" in out


def test_runs_with_different_benign_hosts_get_no_loss_number(tmp_path, monkeypatch, capsys):
    write_run(tmp_path, "a3s_r1", None, {"benign1": 100, "benign2": 0})
    write_run(tmp_path, "n20000_r1", BOTH, {"benign1": 100, "benign2": 100})
    out = run(monkeypatch, capsys, tmp_path)
    assert "khác host benign" in out and "mất" not in out
