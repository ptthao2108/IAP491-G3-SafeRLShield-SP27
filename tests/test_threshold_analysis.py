"""scripts/threshold_analysis.py: quy tắc đánh giá K1-K6 chốt trước khi đo. Không cần Docker."""

import pytest

from scripts import threshold_analysis as ta


def row(active=1, action="no_op", target="", pre=0.0, post=0.0, **extra):
    return {"attack_active": active, "final_action": action, "final_target": target,
            "attacker1_tot_pps": pre, "attacker1_post_tot_pps": post, "attacker2_tot_pps": 0.0,
            "attacker2_post_tot_pps": 0.0, "health_ok": 1, **extra}


# K1
def test_any_action_without_an_attack_is_a_false_positive():
    rows = [row(active=0), row(active=0, action="rate_limit", target="10.10.1.11")]
    assert ta.false_positive_steps(rows, attack=False) == 1


def test_during_an_attack_only_subnet_blocks_and_benign_targets_are_false_positives():
    rows = [row(action="block_ip", target="10.10.1.21"), row(action="block_subnet", target="10.10.1.0/24"),
            row(action="rate_limit", target="10.10.1.12")]
    assert ta.false_positive_steps(rows, attack=True) == 2


# K3
def test_reduction_counts_only_steps_after_the_first_real_action():
    rows = [row(pre=1000, post=1000), row(action="block_ip", target="10.10.1.21", pre=1000, post=1000),
            row(pre=1000, post=100), row(pre=1000, post=100)]
    assert ta.reduction(rows) == 0.9
    assert ta.first_action_step(rows) == 1


def test_no_action_means_zero_reduction_when_there_was_attack_traffic():
    assert ta.reduction([row(pre=500, post=500)]) == 0.0


def test_no_attacker_traffic_gives_no_reduction_number():
    assert ta.reduction([row(pre=0, post=0)]) is None


def test_reduction_can_sum_over_both_attackers():
    r1 = row(action="block_ip", target="x", pre=10, post=10)
    r2 = row(pre=100, post=10)
    r2["attacker2_tot_pps"], r2["attacker2_post_tot_pps"] = 100.0, 10.0
    assert ta.reduction([r1, r2], attackers=("attacker1", "attacker2")) == 0.9


# K2, K5
def test_benign_lost_is_relative_to_the_benign_only_rate():
    assert ta.benign_lost(rps=9.0, baseline_rps=10.0) == 0.1


@pytest.mark.parametrize("p95, avail, expected", [(399.0, 1.0, False), (400.0, 1.0, True), (30.0, 0.94, True), (30.0, 0.95, False)])
def test_gate_uses_the_config_thresholds(p95, avail, expected):
    assert ta.passes_gate(p95, avail) is expected


# K6
def test_separable_metric_gets_a_geometric_midpoint_threshold():
    out = ta.separability(benign=[0, 2, 4], attack=[100, 120, 140, 160, 180, 200, 220, 240, 260, 280])
    assert out["separable"] is True and out["benign_max"] == 4
    assert out["attack_p10"] == 118.0 and out["proposed"] == 22   # ceil(sqrt(4 * 118))


def test_overlapping_metric_is_reported_as_not_separable_and_gets_no_threshold():
    out = ta.separability(benign=[0, 30], attack=[10, 20, 30, 40, 50])
    assert out["separable"] is False and out["proposed"] is None


def test_zero_benign_max_does_not_collapse_the_threshold_to_zero():
    assert ta.separability(benign=[0, 0], attack=[50, 50, 50])["proposed"] == 8


# K4
def test_rate_limit_pick_is_the_highest_level_that_passes_in_all_three_repetitions():
    per_rate = {50: {"reductions": [0.95, 0.96, 0.94], "benign_lost": [0.01, 0.0, 0.02]},
                150: {"reductions": [0.9, 0.85, 0.88], "benign_lost": [0.01, 0.03, 0.02]},
                300: {"reductions": [0.9, 0.7, 0.88], "benign_lost": [0.01, 0.03, 0.02]},
                500: {"reductions": [0.9, 0.9, 0.9], "benign_lost": [0.01, 0.06, 0.02]}}
    assert ta.pick_rate_limit(per_rate) == 150


def test_no_level_passing_means_no_pick():
    assert ta.pick_rate_limit({50: {"reductions": [0.1, 0.1, 0.1], "benign_lost": [0, 0, 0]}}) is None


def test_missing_repetition_cannot_pass():
    assert ta.pick_rate_limit({50: {"reductions": [0.9, 0.9], "benign_lost": [0, 0]}}) is None


def test_metric_matches_what_static_rules_compares_against_its_thresholds():
    r = {"benign1_dports": 3.0, "benign1_scan_pps": 9.0, "benign1_syn_conns": 4.0, "benign1_syn_pps": 1.0,
         "benign1_http_pps": 14.0, "benign1_http_conns": 6.0}
    assert [ta.metric(r, "benign1", k) for k in ("scan", "syn", "http_pps", "http_conns")] == [9.0, 4.0, 14.0, 6.0]


# Mitigation theo SPEC §12: 1 - (attack tới web khi phòng thủ) / (cùng đại lượng ở No-op cùng ô), cửa sổ = cả cửa sổ tấn công
def test_attack_to_web_counts_the_whole_attack_window_including_the_first_action_step():
    rows = [row(active=0, pre=900, post=900), row(action="block_ip", target="10.10.1.21", pre=1000, post=1000),
            row(pre=1000, post=100), row(pre=1000, post=100)]
    assert ta.attack_to_web_pps(rows) == 1200  # bước ra lệnh đầu (1000) có tính; bước trước tấn công (900) thì không


def test_attack_to_web_sums_both_attackers():
    r = row(pre=500, post=200)
    r["attacker2_post_tot_pps"] = 50.0
    assert ta.attack_to_web_pps([r], ("attacker1", "attacker2")) == 250


def test_mitigation_compares_with_the_mean_of_the_no_op_runs():
    assert ta.mitigation(defended=[400.0], noop=[1000.0, 1000.0, 1000.0]) == 0.6
    assert ta.mitigation(defended=[400.0], noop=[800.0, 1200.0]) == 0.6  # trung bình No-op là 1000


def test_mitigation_has_no_number_without_a_no_op_denominator():
    assert ta.mitigation(defended=[400.0], noop=[]) is None
    assert ta.mitigation(defended=[400.0], noop=[0.0, 0.0]) is None


def test_mitigation_can_be_negative_when_the_defense_let_more_through():
    assert ta.mitigation(defended=[1100.0], noop=[1000.0]) == -0.1


def test_an_ignored_command_is_not_the_first_real_action():
    ignored = row(action="rate_limit", target="10.10.1.21", pre=1000, post=1000, executed_action="no_op")
    applied = row(action="block_ip", target="10.10.1.21", pre=1000, post=1000, executed_action="block_ip")
    rows = [ignored, applied, row(pre=1000, post=100, executed_action="no_op")]
    assert ta.first_action_step(rows) == 1 and ta.reduction(rows) == 0.9
    assert ta.false_positive_steps(rows, attack=False) == 2      # K1 vẫn đếm theo đề xuất
