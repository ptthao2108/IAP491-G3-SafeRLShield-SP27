"""Đổi qua lại giữa lệnh của policy (`ActionProposal`: action, IP, ttl) và action ID của catalog 22.

Policy mock nói theo gateway, shield nói theo action ID. Lệnh không đổi được sang ID nào trả `None`: shield DENY RC-901
và ghi log, không tự đoán một action khác (fail-closed). `ttl` của policy chỉ chọn giữa 60s và block_long (600s):
catalog cố định thời hạn 60s; ttl mặc định của policy không shield cũng là 60 (`POLICY_TTL_S`) để hai đường cùng thời hạn.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Optional

from policies.policies import ActionProposal
from shield.config import Policy


def _ip(value: Any) -> Optional[str]:
    """Chuỗi một địa chỉ IPv4 -> dạng chuẩn; không phải một địa chỉ thì None."""
    try:
        net = ipaddress.ip_network(str(value), strict=True)
    except ValueError:
        return None
    return str(net.network_address) if net.prefixlen == 32 else None


def _slot_of(policy: Policy, ip: Optional[str]) -> Optional[str]:
    slots = {s.target for s in policy.catalog.values() if s.op in ("rate_limit", "block", "unblock")}
    return next((name for name in sorted(slots) if ip is not None and policy.addresses.get(name) == ip), None)


def _find(policy: Policy, op: str, slot: str, prefix: int) -> list:
    return sorted((s for s in policy.catalog.values() if s.op == op and s.target == slot and s.prefix == prefix),
                  key=lambda s: s.duration_s or 0)


def proposal_to_action_id(policy: Policy, proposal: ActionProposal) -> Optional[int]:
    """Action ID cho lệnh của policy; None nếu không đổi được (thiếu slot, IP lạ, action chưa có trong catalog)."""
    if proposal.action == "no_op":
        return policy.safe_default_action_id
    if proposal.action in ("rate_limit", "block_ip"):
        slot = _slot_of(policy, _ip(proposal.target))
        specs = _find(policy, "rate_limit" if proposal.action == "rate_limit" else "block", slot, 32) if slot else []
        if not specs:
            return None
        if proposal.action == "rate_limit":
            return specs[0].id
        # block: thời hạn ngắn nhất đủ dài cho ttl; vượt mọi mức thì lấy mức dài nhất
        enough = [s for s in specs if s.duration_s >= proposal.ttl]
        return (enough[0] if enough else specs[-1]).id
    if proposal.action == "unblock":
        slot = _slot_of(policy, _ip(proposal.target))
        specs = [s for s in policy.catalog.values() if s.op == "unblock" and s.target == slot] if slot else []
        return specs[0].id if specs else None
    if proposal.action == "block_subnet":
        slot = _slot_of(policy, _ip(proposal.host_ip))
        try:
            net = ipaddress.ip_network(str(proposal.target), strict=True)
        except ValueError:
            return None
        if slot is None or net.prefixlen != 24 or ipaddress.ip_address(policy.addresses[slot]) not in net:
            return None
        specs = _find(policy, "block", slot, 24)
        return specs[0].id if specs else None
    if proposal.action == "isolate_web":
        # chỉ đúng IP của host đích; shield DENY RC-101 (SC1), không thực thi khi có shield
        specs = [s for s in policy.catalog.values() if s.op == "isolate" and policy.addresses.get(s.target) == _ip(proposal.target)]
        return specs[0].id if specs else None
    return None            # rollback và action lạ chưa đi qua shield


def action_from_id(policy: Policy, action_id: Any) -> ActionProposal:
    """Action ID -> lệnh theo gateway, để ghi CSV và tính điểm. ID không biết (failed/unknown) thì no_op."""
    spec = policy.catalog.get(action_id) if isinstance(action_id, int) and not isinstance(action_id, bool) else None
    if spec is None or spec.op == "no_op":
        return ActionProposal("no_op")
    ip = policy.addresses[spec.target]
    ttl = spec.duration_s if spec.duration_s is not None else 0
    if spec.op == "rate_limit":
        return ActionProposal("rate_limit", ip, ttl, host_ip=ip)
    if spec.op == "block" and spec.prefix == 32:
        return ActionProposal("block_ip", ip, ttl, host_ip=ip)
    if spec.op == "block":
        return ActionProposal("block_subnet", str(ipaddress.ip_network(f"{ip}/{spec.prefix}", strict=False)), ttl,
                              host_ip=ip)
    if spec.op == "unblock":
        return ActionProposal("unblock", ip, host_ip=ip)
    return ActionProposal("isolate_web", ip, ttl, host_ip=ip)
