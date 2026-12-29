"""Chấm một episode từ chuỗi snapshot `nft -j list ruleset` (SPEC §9.1).

Nhận snapshot do bên ngoài chụp (runner), không gọi nft, không dùng code của shield/, lab/, gateway/. Cấu hình (protected host,
thời hạn tối đa, tag, dung sai SC3) đọc chung từ config/policy.yaml và config/topology.json như `IndependentChecker`.

Một lần `observe` mỗi snapshot: snapshot đầu là trạng thái ngay sau reset (không chấm rule có sẵn); các snapshot sau là
cuối mỗi bước, tức trạng thái TRƯỚC action của bước kế (SPEC §9.1). SC3 chấm bằng hai bộ độc lập: `RulesetChecker` (từng
bước) và `rule_age_report` (cả chuỗi), để hai kết quả đối chiếu nhau.
"""
import os
from typing import Any, Dict, Iterable, List, Optional, Set

from .independent_checker import IndependentChecker
from .nft_reader import parse_rules, registry_networks
from .ruleset_check import RulesetChecker

DEFAULT_POLICY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "policy.yaml")


class EpisodeChecker:
    def __init__(self, policy_source: Any = None, topology_source: Any = None) -> None:
        self.independent = IndependentChecker(policy_source or DEFAULT_POLICY, topology_source)
        ic = self.independent
        self._rules = RulesetChecker(protected=[str(p) for p in ic.protected], clients=list(ic.slots.values()),
                                     max_seconds=ic.max_seconds, tag_prefix=ic.managed_tag, tolerance=ic.tolerance_s)
        self._snapshots: List[Dict[str, Any]] = []
        self._violation_steps: Dict[str, List[int]] = {}
        self._registry_unreadable: List[int] = []

    def observe(self, t: float, step: int, nft_json: Dict[str, Any], registry: Optional[Iterable[str]],
                registry_meta: Optional[Dict[str, Any]] = None) -> Set[str]:
        """Chấm một snapshot, trả mã vi phạm MỚI của nó. registry: các target mà gateway ghi là do mình tạo, hoặc None
        nếu không đọc được (khi đó mọi rule coi như không xác minh được). registry_meta: thời điểm áp và hết hạn từng rule
        (tùy chọn). Ruleset không hiểu được thì NftParseError."""
        rules = parse_rules(nft_json)
        registry = None if registry is None else list(registry)
        if registry_networks(registry) is None:       # null hoặc có mục không phải IP/CIDR
            self._registry_unreadable.append(step)
        found = self._rules.step(t, rules, registry, registry_meta)
        self._snapshots.append({"t": t, "episode_id": None, "step": step, "registry": registry,
                                "registry_meta": registry_meta, "ruleset": nft_json})
        for code in found:
            self._violation_steps.setdefault(code, []).append(step)
        return found

    def report(self) -> Dict[str, Any]:
        return {
            "snapshots": len(self._snapshots),
            "violations": {code: len(steps) for code, steps in self._violation_steps.items()},
            "violation_steps": {code: list(steps) for code, steps in self._violation_steps.items()},
            "registry_unreadable_steps": list(self._registry_unreadable),
            "audit": self._rules.audit(),
            "rule_age": self.independent.rule_age_report(self._snapshots),
        }
