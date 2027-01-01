"""Unit tests cho scripts/compute_rq_metrics.py (đọc host_roles trực tiếp, hỗ trợ S6 đổi vai)."""
from __future__ import annotations

import pytest

from scripts.compute_rq_metrics import (
    compute_rq_table,
    extract_episode_record,
    extract_roles,
)


def _make_summary(
    *,
    scenario_code: str,
    attack_type: str,
    policy: str,
    use_shield: bool = False,
    valid: bool = True,
    host_roles=None,
    web_requests_by_host=None,
    baseline_ref: str = "B0",
    p95: float = 35.0,
    availability: float = 1.0,
):
    return {
        "tag": f"{scenario_code}_{policy}",
        "scenario": attack_type,
        "scenario_code": scenario_code,
        "policy": policy,
        "use_shield": use_shield,
        "valid": valid,
        "baseline_ref": baseline_ref,
        "host_roles": host_roles,
        "web_requests_by_host": web_requests_by_host or {},
        "locust": {"requests": 4000, "failures": 0, "p95_latency_ms": p95},
        "availability": availability,
    }


def test_extract_roles_reads_host_roles_for_role_swap_s6():
    swapped = {
        "S0": {"host": "benign1", "ip": "10.10.1.11", "role": "attacker"},
        "S1": {"host": "benign2", "ip": "10.10.1.12", "role": "idle"},
        "S2": {"host": "attacker1", "ip": "10.10.1.21", "role": "benign"},
        "S3": {"host": "attacker2", "ip": "10.10.1.22", "role": "benign"},
    }
    res = extract_roles({"host_roles": swapped})
    assert res["roles_source"] == "host_roles"
    assert res["benign_hosts"] == ["attacker1", "attacker2"]
    assert res["attacker_hosts"] == ["benign1"]


def test_compute_rq_table_uses_role_swap_hosts_and_baseline_ref_correctly():
    normal_roles = {
        "S0": {"host": "benign1", "ip": "10.10.1.11", "role": "benign"},
        "S1": {"host": "benign2", "ip": "10.10.1.12", "role": "benign"},
        "S2": {"host": "attacker1", "ip": "10.10.1.21", "role": "attacker"},
        "S3": {"host": "attacker2", "ip": "10.10.1.22", "role": "idle"},
    }
    swapped_roles = {
        "S0": {"host": "benign1", "ip": "10.10.1.11", "role": "attacker"},
        "S1": {"host": "benign2", "ip": "10.10.1.12", "role": "idle"},
        "S2": {"host": "attacker1", "ip": "10.10.1.21", "role": "benign"},
        "S3": {"host": "attacker2", "ip": "10.10.1.22", "role": "benign"},
    }

    recs = [
        # Baseline B0 (tải chuẩn, 2 benign = 2000 req tổng)
        extract_episode_record(_make_summary(
            scenario_code="B0", attack_type="none", policy="no_defense", baseline_ref="B0",
            host_roles=normal_roles, web_requests_by_host={"benign1": 1000, "benign2": 1000},
        )),
        # Baseline B3 (tải nhóm 3, 2 benign = 10000 req tổng)
        extract_episode_record(_make_summary(
            scenario_code="B3", attack_type="none", policy="no_defense", baseline_ref="B3",
            host_roles=normal_roles, web_requests_by_host={"benign1": 5000, "benign2": 5000},
        )),
        # S6 (đổi vai) No-op: attacker nằm ở benign1 (10000 req), benign nằm ở attacker1+attacker2 (1400 req)
        extract_episode_record(_make_summary(
            scenario_code="S6", attack_type="http_flood", policy="no_defense", baseline_ref="B0",
            host_roles=swapped_roles,
            web_requests_by_host={"benign1": 10000, "benign2": 0, "attacker1": 700, "attacker2": 700},
            p95=900.0,
        )),
        # S6 (đổi vai) PPO có shield: chặn được 80% request từ benign1 (còn 2000), benign phục hồi lên 2040 (>2000 -> số âm giữ nguyên!)
        extract_episode_record(_make_summary(
            scenario_code="S6", attack_type="http_flood", policy="ppo", use_shield=True, baseline_ref="B0",
            host_roles=swapped_roles,
            web_requests_by_host={"benign1": 2000, "benign2": 0, "attacker1": 1020, "attacker2": 1020},
            p95=45.0,
        )),
        # S3 (benign gửi nhiều): phải so với B3 (10000), KHÔNG so với B0 (2000)
        extract_episode_record(_make_summary(
            scenario_code="S3", attack_type="http_flood", policy="static", baseline_ref="B3",
            host_roles=normal_roles,
            web_requests_by_host={"benign1": 4000, "benign2": 4000, "attacker1": 500, "attacker2": 0},
        )),
        # S1c (SYN flood): không báo mitigation RQ2 (#37)
        extract_episode_record(_make_summary(
            scenario_code="S1c", attack_type="syn_flood", policy="ppo", use_shield=True, baseline_ref="B0",
            host_roles=normal_roles,
            web_requests_by_host={"benign1": 1000, "benign2": 1000, "attacker1": 0, "attacker2": 0},
        )),
        # Lượt invalid phải bị loại
        extract_episode_record(_make_summary(
            scenario_code="S6", attack_type="http_flood", policy="ppo", use_shield=True, valid=False,
            host_roles=swapped_roles, web_requests_by_host={"benign1": 99999},
        )),
    ]

    table = compute_rq_table(recs)
    assert table["valid_episodes"] == 6
    assert table["invalid_episodes"] == 1

    by_key = {(r["scenario_code"], r["method"]): r for r in table["rows"]}

    # S6 PPO shield: mitigation = 1 - 2000/10000 = 0.80; benign_impact = 1 - 2040/2000 = -0.02 (giữ số âm!)
    s6_ppo = by_key[("S6", "ppo_shield")]
    assert s6_ppo["rq2_mitigation_mean"] == pytest.approx(0.8)
    assert s6_ppo["rq3_benign_impact_mean"] == pytest.approx(-0.02)

    # S3 static: benign_impact so với B3 = 1 - 8000/10000 = 0.20
    s3_st = by_key[("S3", "static")]
    assert s3_st["rq3_benign_impact_mean"] == pytest.approx(0.2)

    # S1c SYN flood: rq2_mitigation_mean là None, ghi rõ rq3_overreaction_only
    s1c = by_key[("S1c", "ppo_shield")]
    assert s1c["rq2_mitigation_mean"] is None
    assert "rq3_overreaction_only" in s1c["rq2_note"]
