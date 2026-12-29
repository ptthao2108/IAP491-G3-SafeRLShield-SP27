import copy
import os

import yaml

from shield.config import Policy, load_topology
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_PATH = os.path.join(ROOT, "config", "policy.yaml")


def base_dict():
    with open(POLICY_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def make_policy(mutator=None, topo_mutator=None) -> Policy:
    """Tạo biến thể policy.
    mutator(sp) sửa dict `shield_policy`; topo_mutator(topo) sửa topology (IP) từ config/topology.json."""
    d = copy.deepcopy(base_dict())
    if mutator:
        mutator(d["shield_policy"])
    topo = load_topology(None)
    if topo_mutator:
        topo_mutator(topo)
    return Policy.from_dict(d, topology=topo)


class HealthyShield(RuntimeActionShield):
    """Shield cho test: khi test không truyền nhãn thì coi gateway khỏe (registry đọc được, chưa có rule nào).

    `RuntimeActionShield` thật fail-closed khi thiếu nhãn (SPEC §7 SC3 (d)); test về thiếu nhãn dùng `RuntimeActionShield`.
    """

    def decide(self, proposal_id, label=None):
        return super().decide(proposal_id, label if label is not None else RuleLabel(registry_ok=True, active={}))


def make_shield(mutator=None, topo_mutator=None) -> RuntimeActionShield:
    return HealthyShield(make_policy(mutator, topo_mutator))


def label(managed=(), would_remove=None, registry_ok=True, active=None) -> RuleLabel:
    """Nhãn cho test. `active=None`: enforcement không cung cấp (shield không kiểm được lệnh lặp, RC-402)."""
    return RuleLabel(
        registry_ok=registry_ok,
        managed=frozenset(managed),
        would_remove={k: frozenset(v) for k, v in (would_remove or {}).items()},
        active=None if active is None else {k: frozenset(v) for k, v in active.items()},
    )


# Nhãn dạng dict (như trong decision log) của gateway khỏe: registry đọc được, chưa slot nào có rule.
HEALTHY_DICT = {"registry_ok": True, "managed": [], "would_remove": {}, "active": {}}
