"""Đọc và kiểm tra cấu hình shield: policy.yaml (luật) và topology.json (IP).

Nguyên tắc:
- IP chỉ được khai báo ở config/topology.json (SPEC §4.1). policy.yaml chỉ tham chiếu tên.
- Mọi lỗi cấu hình làm nạp thất bại (PolicyError). Không có chế độ "bỏ qua" khiến SC1 tắt.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from .models import OPS, SCOPED_OPS, ActionSpec

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")


class PolicyError(ValueError):
    """Cấu hình sai (policy hoặc topology). Không phải lỗi runtime."""


@dataclass
class Policy:
    version: str
    protected_hosts: Tuple[str, ...]          # IP của các protected host (đã resolve từ topology)
    addresses: Dict[str, str]                 # tên -> IP, lấy từ topology
    max_prefix_scope: int
    max_duration_s: int
    managed_rule_tag: str
    safe_default_action_id: int
    default_decision: str
    catalog: Dict[int, ActionSpec]
    substitute_map: Dict[int, int]
    policy_version: str                       # hash của nội dung policy, ghi vào mỗi dòng log
    raw: Dict[str, Any] = field(repr=False, default_factory=dict)
    topology: Dict[str, Any] = field(repr=False, default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    # ---- tạo policy ----
    @classmethod
    def from_file(cls, path: str, topology_path: Optional[str] = None) -> "Policy":
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except OSError as e:
            raise PolicyError(f"Không đọc được policy: {path} ({e})") from e
        return cls.from_dict(data, topology=load_topology(topology_path))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], topology: Any = None) -> "Policy":
        """`topology`: dict, đường dẫn tới file JSON, hoặc None (dùng config/topology.json)."""
        d = copy.deepcopy(dict(data))
        sp = d.get("shield_policy", d)
        if "addresses" in sp:
            raise PolicyError("policy không được khai báo 'addresses': IP chỉ nằm trong config/topology.json")
        topo = load_topology(topology)
        addresses = _addresses_from_topology(topo)
        try:
            catalog = _parse_catalog(sp["action_catalog"])
            policy = cls(
                version=str(sp.get("version", "")),
                protected_hosts=(),
                addresses=addresses,
                max_prefix_scope=int(sp.get("max_scope_prefix", 32)),
                max_duration_s=int(sp.get("max_duration_seconds", 60)),
                managed_rule_tag=str(sp.get("managed_rule_tag", "")),
                safe_default_action_id=int(sp.get("safe_default_action_id", 0)),
                default_decision=str(sp.get("default_decision", "DENY")),
                catalog=catalog,
                substitute_map={int(k): int(v) for k, v in dict(sp.get("substitute_map", {})).items()},
                policy_version=_hash({"policy": sp, "topology": topo}),
                raw=d,
                topology=copy.deepcopy(topo),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise PolicyError(f"Policy sai cấu trúc: {e!r}") from e
        policy.protected_hosts = _resolve_protected(sp.get("protected_hosts"), addresses)
        policy._validate()
        return policy

    def to_dict(self) -> Dict[str, Any]:
        """Bản sao dict gốc của policy (dùng để tạo biến thể trong test hoặc nạp vào checker)."""
        return copy.deepcopy(self.raw)

    def topology_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(self.topology)

    # ---- kiểm tra ----
    def _validate(self) -> None:
        if self.default_decision != "DENY":
            raise PolicyError("default_decision phải là DENY (fail-safe)")
        if not self.protected_hosts:
            raise PolicyError("protected_hosts rỗng: SC1 sẽ bị vô hiệu hóa")
        safe = self.catalog.get(self.safe_default_action_id)
        if safe is None or safe.op != "no_op":
            raise PolicyError("safe_default_action_id phải trỏ tới một action có op = no_op")
        for k, v in self.substitute_map.items():
            if k not in self.catalog or v not in self.catalog:
                raise PolicyError(f"substitute_map {k}->{v} trỏ tới action không có trong catalog")
        for spec in self.catalog.values():
            if spec.op in SCOPED_OPS:
                if spec.target is None or spec.prefix is None or spec.duration_s is None:
                    raise PolicyError(f"Action {spec.id} ({spec.op}) cần target, prefix, duration_s")
            if spec.op in ("unblock", "isolate") and spec.target is None:
                raise PolicyError(f"Action {spec.id} ({spec.op}) cần target")
            if spec.target is not None and spec.target not in self.addresses:
                # Không raise: lỗi này được xử lý lúc chạy bằng RC-902 (xem tài liệu đặc tả)
                self.warnings.append(f"Action {spec.id}: target '{spec.target}' chưa có trong topology")


# ---- topology ----
def load_topology(source: Any = None) -> Dict[str, Any]:
    """Đọc topology. source: None (config/topology.json), đường dẫn, hoặc dict."""
    if isinstance(source, Mapping):
        return dict(source)
    path = DEFAULT_TOPOLOGY_PATH if source is None else source
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError as e:
        raise PolicyError(f"Thiếu topology: {path}") from e
    except (OSError, json.JSONDecodeError) as e:
        raise PolicyError(f"Topology không đọc được: {path} ({e})") from e
    if not isinstance(data, dict):
        raise PolicyError("topology phải là một đối tượng JSON")
    return data


def _addresses_from_topology(topo: Mapping[str, Any]) -> Dict[str, str]:
    slots = topo.get("slots")
    hosts = topo.get("hosts", {})
    if not isinstance(slots, Mapping) or not slots:
        raise PolicyError("topology thiếu 'slots' (ánh xạ S0..S3 -> IP)")
    if not isinstance(hosts, Mapping):
        raise PolicyError("topology: 'hosts' phải là đối tượng")
    out: Dict[str, str] = {}
    for section in (slots, hosts):
        for name, ip in section.items():
            name = str(name)
            if name in out:
                raise PolicyError(f"topology: tên '{name}' khai báo hai lần")
            out[name] = str(_ip(ip, f"topology[{name}]"))
    ips = list(out.values())
    if len(set(ips)) != len(ips):
        raise PolicyError("topology: hai tên khác nhau cùng một IP")
    return out


def _resolve_protected(names: Any, addresses: Mapping[str, str]) -> Tuple[str, ...]:
    if not isinstance(names, list) or not names:
        raise PolicyError("protected_hosts phải là danh sách tên khác rỗng (SC1 không được tắt)")
    out = []
    for n in names:
        if n not in addresses:
            raise PolicyError(f"protected_hosts: '{n}' không có trong topology")
        out.append(addresses[n])
    return tuple(out)


# ---- hàm phụ ----
def _ip(value: Any, where: str):
    try:
        return ipaddress.ip_address(str(value))
    except ValueError as e:
        raise PolicyError(f"{where}: '{value}' không phải địa chỉ IP hợp lệ") from e


def _hash(sp: Mapping[str, Any]) -> str:
    blob = json.dumps(sp, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:12]


def _parse_catalog(items: List[Mapping[str, Any]]) -> Dict[int, ActionSpec]:
    catalog: Dict[int, ActionSpec] = {}
    for it in items:
        aid = it["id"]
        if isinstance(aid, bool) or not isinstance(aid, int):
            raise PolicyError(f"id phải là số nguyên: {aid!r}")
        if aid in catalog:
            raise PolicyError(f"id trùng trong action_catalog: {aid}")
        op = it["op"]
        if op not in OPS:
            raise PolicyError(f"Action {aid}: op '{op}' không hợp lệ (cho phép: {OPS})")
        catalog[aid] = ActionSpec(
            id=aid,
            name=str(it.get("name", f"action_{aid}")),
            op=op,
            target=it.get("target"),
            prefix=None if it.get("prefix") is None else int(it["prefix"]),
            duration_s=None if it.get("duration_s") is None else int(it["duration_s"]),
        )
    if not catalog:
        raise PolicyError("action_catalog rỗng")
    return catalog
