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


def make_shield(mutator=None, topo_mutator=None) -> RuntimeActionShield:
    return RuntimeActionShield(make_policy(mutator, topo_mutator))


def label(managed=(), would_remove=None, registry_ok=True) -> RuleLabel:
    return RuleLabel(
        registry_ok=registry_ok,
        managed=frozenset(managed),
        would_remove={k: frozenset(v) for k, v in (would_remove or {}).items()},
    )
