"""Đổi ActionProposal (lệnh theo gateway) sang action ID của catalog 22 và ngược lại (`lab/proposal_map.py`)."""
import pytest

from lab.proposal_map import action_from_id, proposal_to_action_id
from policies.policies import ActionProposal

S0, S1, S2, S3 = "10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22"


def P(action, target="", ttl=30, **kw):
    return ActionProposal(action, target, ttl, **kw)


@pytest.mark.parametrize("proposal,expected", [
    (P("no_op"), 0),
    (P("rate_limit", S0), 1), (P("rate_limit", S1), 4), (P("rate_limit", S2), 7), (P("rate_limit", S3), 10),
    (P("block_ip", S0, 30), 2), (P("block_ip", S2, 60), 8), (P("block_ip", S3, 1), 11),
    # thời hạn lớn hơn 60s: block_long (shield sẽ đưa về 60s, RC-301)
    (P("block_ip", S2, 90), 19), (P("block_ip", S0, 600), 17), (P("block_ip", S1, 9999), 18),
    # block_subnet: slot lấy từ host_ip, target phải là /24 chứa host đó
    (P("block_subnet", "10.10.1.0/24", 90, host_ip=S2), 15),
    (P("block_subnet", "10.10.1.0/24", 60, host_ip=S0), 13),
])
def test_proposal_to_action_id(policy, proposal, expected):
    assert proposal_to_action_id(policy, proposal) == expected


@pytest.mark.parametrize("proposal", [
    P("block_subnet", "10.10.1.0/24"),                                   # thiếu host_ip: không biết slot
    P("block_subnet", "10.10.1.0/24", host_ip="10.10.1.99"),             # host không phải slot nào
    P("block_subnet", "10.10.1.0/24", host_ip="10.10.2.10"),             # host ngoài dải
    P("block_subnet", "10.10.1.21/32", host_ip=S2),                      # không phải /24
    P("block_ip", "10.10.1.99"), P("rate_limit", ""), P("block_ip", "không phải ip"),
    P("block_ip", "10.10.1.0/24"),                                       # block_ip phải là một địa chỉ
    P("rollback"), P("???"),
    P("isolate_web", S2), P("isolate_web", ""), P("isolate_web", "10.10.2.0/24"),   # isolate_web chỉ nhận đúng IP web
])
def test_unmappable_proposal_gives_none_so_shield_denies_it(policy, proposal):
    assert proposal_to_action_id(policy, proposal) is None


def test_mapping_is_per_slot_not_by_order(policy):
    # tên slot lấy từ topology, không đoán theo thứ tự IP
    ids = {ip: proposal_to_action_id(policy, P("block_ip", ip, 60)) for ip in (S0, S1, S2, S3)}
    assert ids == {S0: 2, S1: 5, S2: 8, S3: 11}


@pytest.mark.parametrize("aid,action,target,ttl", [
    (0, "no_op", "", None),
    (7, "rate_limit", S2, 60),
    (8, "block_ip", S2, 60),
    (19, "block_ip", S2, 600),
    (15, "block_subnet", "10.10.1.0/24", 60),
    (9, "unblock", S2, None),
    (21, "isolate_web", "10.10.2.10", 60),
])
def test_action_from_id(policy, aid, action, target, ttl):
    a = action_from_id(policy, aid)
    assert (a.action, a.target) == (action, target)
    if ttl is not None:
        assert a.ttl == ttl


@pytest.mark.parametrize("bad", [None, 22, -1, "8", True])
def test_action_from_unknown_id_is_no_op(policy, bad):
    # không biết gateway đã áp gì (failed/unknown): coi như không có hành động để tính điểm
    assert action_from_id(policy, bad).action == "no_op"


def test_roundtrip_for_slot_actions(policy):
    for aid in (1, 2, 4, 5, 7, 8, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20):
        a = action_from_id(policy, aid)
        if a.action == "block_subnet":
            a.host_ip = policy.addresses[policy.catalog[aid].target]
        assert proposal_to_action_id(policy, a) == aid, aid


def test_isolate_web_maps_to_id_21_so_shield_can_deny_it_with_rc_101(policy):
    web = policy.addresses["WEB"]
    assert proposal_to_action_id(policy, P("isolate_web", web)) == 21
    assert proposal_to_action_id(policy, action_from_id(policy, 21)) == 21


def test_unblock_roundtrip_and_unknown_target(policy):
    for aid in (3, 6, 9, 12):
        assert proposal_to_action_id(policy, action_from_id(policy, aid)) == aid, aid
    assert proposal_to_action_id(policy, P("unblock", "10.10.1.99")) is None
    assert proposal_to_action_id(policy, P("unblock", "10.10.1.0/24")) is None
