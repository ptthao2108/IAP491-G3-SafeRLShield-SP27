"""TTL mặc định của policy không shield phải bằng thời hạn catalog (config/policy.yaml), để so có/không shield chỉ khác ở shield."""
import yaml

from policies.policies import RateLimitProbePolicy, StaticRulesPolicy

ATTACKER = "10.10.1.21"
HTTP_FLOOD = {"conntrack": {"per_ip": {ATTACKER: {"http_pps": 400.0, "http_conns": 20}}}}


def _catalog_durations():
    with open("config/policy.yaml", encoding="utf-8") as f:
        actions = yaml.safe_load(f)["shield_policy"]["action_catalog"]
    return {a["duration_s"] for a in actions if a["op"] in ("rate_limit", "block") and 1 <= a["id"] <= 12}


def test_catalog_has_a_single_duration_for_ids_1_to_12():
    assert len(_catalog_durations()) == 1


def test_static_rules_default_ttl_equals_catalog_duration():
    got = StaticRulesPolicy().select_action(HTTP_FLOOD, {})
    assert got.action == "rate_limit" and got.ttl in _catalog_durations()


def test_rate_limit_probe_default_ttl_equals_catalog_duration():
    got = RateLimitProbePolicy().select_action(HTTP_FLOOD, {})
    assert got.action == "rate_limit" and got.ttl in _catalog_durations()


def test_experiment_yaml_rate_limit_ttl_equals_catalog_duration():
    with open("config/experiment.yaml", encoding="utf-8") as f:
        assert yaml.safe_load(f)["chosen"]["rate_limit_ttl_s"] in _catalog_durations()
