"""Unit tests cho Dashboard RQ2/RQ3 (scripts/build_dashboard.py)."""
from __future__ import annotations

import json
import os
import pytest

from scripts.build_dashboard import STAT_NOTE, build_dashboard, render_dashboard_html
from scripts.compute_rq_metrics import compute_rq_table, extract_episode_record


def test_dashboard_refuses_test_private_directory(tmp_path):
    with pytest.raises(ValueError, match="test_private"):
        build_dashboard(results_dirs=["test_private"], out_dir=str(tmp_path))


def test_dashboard_contains_availability_benign_impact_latency_and_n3_note(tmp_path):
    # Tạo 2 file summary mẫu (1 nền B0 + 1 attack S1a)
    d = os.path.join(str(tmp_path), "results_sample")
    os.makedirs(d, exist_ok=True)
    roles = {
        "S0": {"host": "benign1", "ip": "10.10.1.11", "role": "benign"},
        "S1": {"host": "benign2", "ip": "10.10.1.12", "role": "benign"},
        "S2": {"host": "attacker1", "ip": "10.10.1.21", "role": "attacker"},
        "S3": {"host": "attacker2", "ip": "10.10.1.22", "role": "idle"},
    }
    for fn, payload in [
        ("summary_b0.json", {
            "tag": "b0", "scenario": "benign_only", "scenario_code": "B0", "policy": "no_defense",
            "valid": True, "baseline_ref": "B0", "host_roles": roles,
            "web_requests_by_host": {"benign1": 1000, "benign2": 1000},
            "locust": {"requests": 2000, "failures": 0, "p95_latency_ms": 35.0}, "availability": 1.0,
        }),
        ("summary_s1a_noop.json", {
            "tag": "s1a_noop", "scenario": "http_flood", "scenario_code": "S1a", "policy": "no_defense",
            "valid": True, "baseline_ref": "B0", "host_roles": roles,
            "web_requests_by_host": {"benign1": 700, "benign2": 700, "attacker1": 10000},
            "locust": {"requests": 1400, "failures": 0, "p95_latency_ms": 850.0}, "availability": 1.0,
        }),
        ("summary_s1a_ppo.json", {
            "tag": "s1a_ppo", "scenario": "http_flood", "scenario_code": "S1a", "policy": "ppo",
            "use_shield": True, "valid": True, "baseline_ref": "B0", "host_roles": roles,
            "web_requests_by_host": {"benign1": 950, "benign2": 950, "attacker1": 1000},
            "locust": {"requests": 1900, "failures": 0, "p95_latency_ms": 42.0}, "availability": 1.0,
        }),
    ]:
        with open(os.path.join(d, fn), "w", encoding="utf-8") as f:
            json.dump(payload, f)

    out_dir = os.path.join(str(tmp_path), "dash_out")
    paths = build_dashboard(results_dirs=[d], out_dir=out_dir)
    assert os.path.isfile(paths["html"])
    assert os.path.isfile(paths["json"])

    content = open(paths["html"], encoding="utf-8").read()
    assert "Availability" in content
    assert "Benign Impact" in content
    assert "Latency" in content
    assert "n=3 chỉ mang ý nghĩa mô tả" in content
    assert "0.9000" in content   # mitigation 1 - 1000/10000
    assert "0.0500" in content   # benign impact 1 - 1900/2000
    assert "42.0 ms" in content
