"""lab/runner.py ghi observation 18 chiều của từng bước vào CSV (SPEC §5). Gateway giả; không cần Docker."""
import csv
from math import log1p

import pytest

from contract.observation import OBSERVATION_ORDER
from lab import runner
from tests.test_runner import Lab

A1 = "10.10.1.21"


@pytest.fixture
def lab(monkeypatch, tmp_path):
    return Lab(monkeypatch, tmp_path)


def rows_of(summary):
    with open(summary["step_csv"], encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def run(lab, steps=2):
    return runner.run_episode("http_flood", "no_defense", False, steps=steps, attack_start_step=1,
                              out_dir=str(lab.tmp_path), run_tag="o")


def test_csv_has_one_column_per_observation_field_in_contract_order(lab):
    rows = rows_of(run(lab))
    cols = [c for c in rows[0] if c.startswith("obs_")]
    assert cols == ["obs_" + name.replace(".", "_") for name in OBSERVATION_ORDER]


def test_observation_columns_hold_the_values_the_agent_saw(lab):
    lab.per_ip = {A1: {"tot_pps": 1800.0, "syn_pps": 250.0}}
    row = rows_of(run(lab))[0]
    assert float(row["obs_S2_pkt_rate"]) == pytest.approx(log1p(1800.0) / log1p(10_000.0), abs=1e-5)
    assert float(row["obs_S2_threshold_events"]) == pytest.approx(1 / 6, abs=1e-5)
    assert float(row["obs_S0_pkt_rate"]) == 0.0 and float(row["obs_web_http_success_rate"]) == 1.0


def test_event_window_grows_over_the_episode(lab):
    lab.per_ip = {A1: {"tot_pps": 1800.0}}
    rows = rows_of(run(lab, steps=3))
    assert [float(r["obs_S2_threshold_events"]) for r in rows] == pytest.approx([1 / 6, 2 / 6, 3 / 6], abs=1e-5)


def test_telemetry_the_adapter_cannot_use_aborts_the_episode(lab):
    original = lab.telemetry

    def broken():
        t = original()
        del t["conntrack"]["per_ip"]["10.10.1.22"]
        return t
    lab.telemetry = broken
    with pytest.raises(ValueError, match="10.10.1.22"):
        run(lab)
    assert lab.rollbacks == 1
