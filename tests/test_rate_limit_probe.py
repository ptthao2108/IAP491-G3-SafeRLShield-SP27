import pytest

from policies.policies import RateLimitProbePolicy


def tel(**per_ip):
    return {"conntrack": {"per_ip": {ip: {"http_pps": v} for ip, v in per_ip.items()}}}


ATTACKER, BENIGN = "10.10.1.21", "10.10.1.11"


def test_rate_limits_the_ip_with_the_highest_http_pps_at_the_given_rate():
    p = RateLimitProbePolicy(rate_limit_pps=100).select_action({"conntrack": {"per_ip": {
        BENIGN: {"http_pps": 18.0}, ATTACKER: {"http_pps": 1800.0}}}}, {})
    assert (p.action, p.target, p.rate, p.ttl) == ("rate_limit", ATTACKER, 100, 60)


def test_benign_level_traffic_gets_no_action():
    p = RateLimitProbePolicy().select_action({"conntrack": {"per_ip": {BENIGN: {"http_pps": 21.7}}}}, {})
    assert p.action == "no_op"


def test_threshold_is_inclusive():
    assert RateLimitProbePolicy(http_pps_thresh=200.0).select_action(
        {"conntrack": {"per_ip": {ATTACKER: {"http_pps": 200.0}}}}, {}).action == "rate_limit"
    assert RateLimitProbePolicy(http_pps_thresh=200.0).select_action(
        {"conntrack": {"per_ip": {ATTACKER: {"http_pps": 199.9}}}}, {}).action == "no_op"


@pytest.mark.parametrize("existing", ["rate_limit", "block_ip"])
def test_an_ip_that_already_has_a_rule_is_left_alone(existing):
    p = RateLimitProbePolicy().select_action({"conntrack": {"per_ip": {ATTACKER: {"http_pps": 1800.0}}}},
                                             {ATTACKER: {"action": existing}})
    assert p.action == "no_op"


def test_never_blocks_whatever_the_traffic():
    policy = RateLimitProbePolicy()
    for pps in (0.0, 50.0, 5000.0, 1e6):
        for rules in ({}, {ATTACKER: {"action": "rate_limit"}}):
            a = policy.select_action({"conntrack": {"per_ip": {ATTACKER: {"http_pps": pps}}}}, rules).action
            assert a in ("no_op", "rate_limit")


def test_missing_or_empty_telemetry_is_no_op():
    assert RateLimitProbePolicy().select_action({}, {}).action == "no_op"
    assert RateLimitProbePolicy().select_action({"conntrack": {"per_ip": {}}}, {}).action == "no_op"


@pytest.mark.parametrize("bad", [0, -5, 1.5, None, True])
def test_invalid_rate_is_rejected(bad):
    with pytest.raises(ValueError):
        RateLimitProbePolicy(rate_limit_pps=bad)
