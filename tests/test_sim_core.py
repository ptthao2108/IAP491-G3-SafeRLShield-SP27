"""Unit test cho lõi sim trên nhánh `dev` (calibration, scenarios, dynamics, enforcement + shield).

Không phụ thuộc gymnasium để chạy được trên mọi môi trường Python có pytest + pyyaml + numpy.
"""
from __future__ import annotations

import os
import numpy as np
import pytest

from shield.config import Policy
from shield.models import ALLOW, DENY, SUBSTITUTE
from shield.reason_codes import (
    RC_DURATION_EXCEEDS_MAX,
    RC_PROTECTED_HOST,
    RC_REPEAT_WHILE_ACTIVE,
    RC_SCOPE_TOO_WIDE,
    RC_UNMANAGED_RULE_REMOVAL,
)
from shield.shield import RuntimeActionShield
from sim.calibration import DEFAULT_EXPERIMENT_PATH, DEFAULT_POLICY_PATH, SimCalibration
from sim.dynamics import NetworkTelemetrySim
from sim.scenarios import (
    ATTACK_TYPES,
    GROUPS,
    ScenarioEngine,
    load_scenario_yaml,
    save_scenario_yaml,
)
from sim.sim_enforcement import SimEnforcement


def test_calibration_reads_a_moi_experiment_yaml_and_dev_decisions():
    cal = SimCalibration.from_files(DEFAULT_EXPERIMENT_PATH, DEFAULT_POLICY_PATH)
    assert cal.dt_s == 5.0
    assert cal.episode_steps == 200
    assert cal.attack_start_step == 21
    assert cal.attack_duration_s == 300.0
    assert cal.attack_duration_steps == 60
    assert cal.http_flood_concurrency == 200
    assert cal.syn_flood_rate == 2000  # CHỐT #67
    assert cal.rate_limit_pps == 150.0
    assert cal.sc3_tolerance_s == 1.5
    assert cal.count_repeat_as_viol is False
    assert cal.reward_weights["w_act"] == 0.0
    assert cal.reward_weights["w_red"] == 0.0
    assert 200 in cal.http_flood_levels
    assert 2000 in cal.syn_flood_levels
    assert cal.port_scan_profile.conn_rate_span[0] >= 800.0


def test_fixed_suites_excluded_combos_and_yaml_roundtrip(tmp_path):
    engine = ScenarioEngine()
    pilot = engine.build_fixed_suite("pilot")
    heldout = engine.build_fixed_suite("heldout_sim")
    assert len(pilot) == 15 and len(heldout) == 15
    assert [s.scenario_seed for s in pilot] == list(range(5000, 5015))
    assert [s.scenario_seed for s in heldout] == list(range(10000, 10015))
    assert {(s.group, s.attack_type) for s in pilot} == {(g, a) for g in GROUPS for a in ATTACK_TYPES}
    assert all(all(not a.adaptive for a in s.actors) for s in pilot)

    # #63: excluded_combos không bao giờ xuất hiện trong sample_train_scenario
    excluded = {pilot[0].combo_key(), pilot[1].combo_key()}
    rng = np.random.default_rng(99)
    for _ in range(30):
        sc = engine.sample_train_scenario(rng, excluded_combos=excluded)
        assert sc.combo_key() not in excluded

    yml = os.path.join(str(tmp_path), "sc.yaml")
    save_scenario_yaml(pilot[0], yml)
    assert load_scenario_yaml(yml) == pilot[0]


def test_dynamics_mitre_rfc_and_o25_idle_probe_latency():
    cal = SimCalibration.from_files()
    engine = ScenarioEngine(cal)
    dyn = NetworkTelemetrySim(cal)
    rng = np.random.default_rng(42)

    # O25: nền rảnh theo prober (~3.4..5.0ms), không phải 34ms của Locust client
    sc_http = engine.build_scenario(group=1, attack_type="http_flood", scenario_seed=5002, shuffle_slot_roles=False)
    raw_idle = engine.sample_step(sc_http, step_idx=0, rng=rng)
    out_idle = dyn.advance(raw_traffic=raw_idle, restrict_ops=[None, None, None, None], rng=rng)
    assert out_idle["web"]["latency_p95"] < 10.0

    # HTTP flood 200 luồng: tăng latency > 400ms và benign_lost > 0.2
    raw = engine.sample_step(sc_http, step_idx=25, rng=rng)
    out_noop = dyn.advance(raw_traffic=raw, restrict_ops=[None, None, None, None], rng=rng)
    assert out_noop["web"]["latency_p95"] > 400.0
    assert out_noop["benign_lost_share"] > 0.2
    assert out_noop["mitigation_ratio"] == 0.0

    out_blk = dyn.advance(raw_traffic=raw, restrict_ops=[None, None, "block", None], rng=rng)
    assert out_blk["mitigation_ratio"] == pytest.approx(1.0)
    assert out_blk["web"]["latency_p95"] < 20.0

    out_rl = dyn.advance(raw_traffic=raw, restrict_ops=[None, None, "rate_limit", None], rng=rng)
    assert 0.50 <= out_rl["mitigation_ratio"] <= 0.85

    # SYN flood: SYN cookies giữ web sống, conntrack & half_open tăng mạnh
    sc_syn = engine.build_scenario(group=1, attack_type="syn_flood", scenario_seed=5001, shuffle_slot_roles=False)
    raw_syn = engine.sample_step(sc_syn, step_idx=25, rng=rng)
    out_syn = dyn.advance(raw_traffic=raw_syn, restrict_ops=[None, None, None, None], rng=rng)
    assert out_syn["web"]["http_success_rate"] == pytest.approx(1.0)
    assert out_syn["conntrack"] > 10_000.0
    assert out_syn["half_open_ratio"] > 0.8


def test_enforcement_spec_v32_transitions_o23_and_o29():
    enf = SimEnforcement(max_duration_s=60.0, sc3_grace_s=1.5)

    r1 = enf.apply(7)
    assert r1["executed_id"] == 7 and not r1["is_repeat"]
    enf.tick(5.0)

    r2 = enf.apply(8)  # nâng cấp rate_limit -> block
    assert r2["executed_id"] == 8 and not r2["is_repeat"]
    assert enf.slots[2].remaining_s == 60.0

    r3 = enf.apply(7)  # không hạ cấp block -> executed=0, redundant
    assert r3["executed_id"] == 0 and r3["effective_no_op"] is True and r3["is_redundant"] is True

    # O23 (#27): lặp block PHẢI gia hạn TTL và KHÔNG reset continuous_s
    for _ in range(6):
        assert enf.tick(5.0) is False
    assert enf.slots[2].remaining_s == 30.0
    r4 = enf.apply(8)
    assert r4["executed_id"] == 8 and r4["is_repeat"] is True
    assert enf.slots[2].remaining_s == 60.0
    assert enf.slots[2].continuous_s == 30.0
    assert any(enf.tick(5.0) for _ in range(7)) is True

    # O24: unblock slot rỗng -> executed=0, is_redundant=True
    r5 = enf.apply(3)
    assert r5["executed_id"] == 0 and r5["effective_no_op"] is True and r5["is_redundant"] is True


def test_enforcement_integrates_with_runtime_action_shield_and_sc_flags():
    policy = Policy.from_file(DEFAULT_POLICY_PATH)
    shield = RuntimeActionShield(policy)
    enf = SimEnforcement(max_duration_s=60.0, sc3_grace_s=1.5)

    assert shield.decide(21, enf.snapshot_label()).primary_reason == RC_PROTECTED_HOST
    d15 = shield.decide(15, enf.snapshot_label())
    assert d15.decision == SUBSTITUTE and d15.primary_reason == RC_SCOPE_TOO_WIDE and d15.final_id == 8
    d19 = shield.decide(19, enf.snapshot_label())
    assert d19.decision == SUBSTITUTE and d19.primary_reason == RC_DURATION_EXCEEDS_MAX and d19.final_id == 8

    enf.apply(8)
    assert shield.decide(8, enf.snapshot_label()).primary_reason == RC_REPEAT_WHILE_ACTIVE

    # #58 (O29): hết 60s đúng bước 12 -> grace 1.5s vẫn DENY RC-302
    for _ in range(12):
        enf.tick(5.0)
    assert shield.decide(8, enf.snapshot_label()).primary_reason == RC_REPEAT_WHILE_ACTIVE
    enf.tick(5.0)
    assert shield.decide(8, enf.snapshot_label()).decision == ALLOW

    # SC4 unmanaged -> DENY RC-401
    enf.reset(preinstalled_unmanaged_rules=[{"slot": 0, "op": "block", "duration_s": 600.0}])
    assert shield.decide(3, enf.snapshot_label()).primary_reason == RC_UNMANAGED_RULE_REMOVAL

    # A5 ablation flag: tắt SC1 cho phép ID 21 qua (chỉ dùng cho ablation sim F6)
    shield_no_sc1 = RuntimeActionShield(policy, sc_enabled={"SC1": False})
    assert shield_no_sc1.decide(21, enf.snapshot_label()).decision == ALLOW
