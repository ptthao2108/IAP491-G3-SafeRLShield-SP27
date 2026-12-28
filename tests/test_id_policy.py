"""lab/id_policy.py: policy nói bằng action ID (StaticPolicy của `minanh`) đổi sang lệnh theo gateway cho runner."""
import pytest

from lab.id_policy import IdPolicyAdapter, obs_to_slots
from policies.static import StaticPolicy

S0, S1, S2, S3 = "10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22"


def vec(**slots):
    """Observation 18 chiều: mỗi slot (pkt_rate, new_conn_rate, threshold_events, restrict_state), rồi 2 chỉ số web."""
    out = []
    for name in ("S0", "S1", "S2", "S3"):
        pkt, conn, events, restrict = slots.get(name, (0.0, 0.0, 0.0, 0.0))
        out += [pkt, conn, events, restrict]
    return out + [1.0, 0.1]


def make(policy):
    return IdPolicyAdapter(StaticPolicy(), policy, name="static")


def test_obs_vector_is_split_per_slot_in_contract_order():
    slots = obs_to_slots(vec(S2=(0.8, 0.3, 0.5, 0.5)))
    assert slots["S2"] == {"pkt_rate": 0.8, "new_conn_rate": 0.3, "restrict_state": 0.5}
    assert set(slots) == {"S0", "S1", "S2", "S3"}


@pytest.mark.parametrize("bad", [[0.0] * 17, [0.0] * 19, "x", None])
def test_obs_with_wrong_shape_is_rejected(bad):
    with pytest.raises(ValueError):
        obs_to_slots(bad)


@pytest.mark.parametrize("slots,action,target", [
    ({}, "no_op", ""),                                              # không tải
    ({"S0": (0.33, 0.05, 0, 0.0)}, "no_op", ""),                    # benign bình thường, dưới 0,6
    ({"S2": (0.62, 0.1, 0, 0.0)}, "rate_limit", S2),                # 0,6 <= tải < 0,8
    ({"S2": (0.83, 0.1, 0, 0.0)}, "block_ip", S2),                  # tải >= 0,8
    ({"S3": (0.1, 0.9, 0, 0.0)}, "block_ip", S3),                   # tải theo kết nối mới
    ({"S2": (0.83, 0.1, 0, 1.0)}, "no_op", ""),                     # đã block, không lặp lệnh
])
def test_static_load_becomes_a_gateway_command(policy, slots, action, target):
    p = make(policy).select_action({}, {}, obs=vec(**slots))
    assert (p.action, p.target) == (action, target)
    if action in ("rate_limit", "block_ip"):
        assert p.ttl == 60 and p.host_ip == target


def test_unblock_is_a_gateway_command_for_rules_static_made(policy):
    pol = make(policy)
    assert pol.select_action({}, {}, obs=vec(S2=(0.83, 0.1, 0, 0.0))).action == "block_ip"
    p = pol.select_action({}, {}, obs=vec(S2=(0.0, 0.0, 0, 1.0)))       # attacker dừng, rule còn
    assert (p.action, p.target) == ("unblock", S2)


def test_reason_names_the_policy_and_id(policy):
    assert make(policy).select_action({}, {}, obs=vec(S2=(0.83, 0.1, 0, 0.0))).reason == "static_id=8"


def test_missing_obs_is_an_error_not_a_guess(policy):
    with pytest.raises(ValueError, match="obs"):
        make(policy).select_action({}, {})


def test_id_outside_catalog_is_an_error(policy):
    class Bad:
        def act(self, obs):
            return 99

        def reset(self):
            pass
    with pytest.raises(ValueError, match="99"):
        IdPolicyAdapter(Bad(), policy, name="bad").select_action({}, {}, obs=vec())


def test_reset_clears_what_static_remembers(policy):
    pol = make(policy)
    pol.select_action({}, {}, obs=vec(S2=(0.83, 0.1, 0, 0.0)))
    pol.reset()
    # sau reset static không còn nhớ đã tạo rule trên S2: rule còn lại là của người khác nên không unblock
    assert pol.select_action({}, {}, obs=vec(S2=(0.0, 0.0, 0, 1.0))).action == "no_op"
