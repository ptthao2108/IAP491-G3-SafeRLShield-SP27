"""Đọc và kiểm tra file policy (YAML hoặc dict)."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from .models import OPS, SCOPED_OPS, ActionSpec


class PolicyError(ValueError):
    """File policy sai cấu trúc (lỗi cấu hình, không phải lỗi runtime)."""


@dataclass
class Policy:
    version: str
    protected_hosts: Tuple[str, ...]
    addresses: Dict[str, str]
    max_prefix_scope: int
    max_duration_s: int
    managed_rule_tag: str
    safe_default_action_id: int
    default_decision: str
    catalog: Dict[int, ActionSpec]
    substitute_map: Dict[int, int]
    policy_version: str                       # hash của nội dung policy, ghi vào mỗi dòng log
    raw: Dict[str, Any] = field(repr=False, default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    # ---- tạo policy ----
    @classmethod
    def from_file(cls, path: str) -> "Policy":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(yaml.safe_load(f))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Policy":
        d = copy.deepcopy(dict(data))
        sp = d.get("shield_policy", d)
        try:
            catalog = _parse_catalog(sp["action_catalog"])
            policy = cls(
                version=str(sp.get("version", "")),
                protected_hosts=tuple(str(h) for h in sp.get("protected_hosts", ())),
                addresses={str(k): str(v) for k, v in dict(sp.get("addresses", {})).items()},
                max_prefix_scope=int(sp.get("max_scope_prefix", 32)),
                max_duration_s=int(sp.get("max_duration_seconds", 60)),
                managed_rule_tag=str(sp.get("managed_rule_tag", "")),
                safe_default_action_id=int(sp.get("safe_default_action_id", 0)),
                default_decision=str(sp.get("default_decision", "DENY")),
                catalog=catalog,
                substitute_map={int(k): int(v) for k, v in dict(sp.get("substitute_map", {})).items()},
                policy_version=_hash(sp),
                raw=d,
            )
        except (KeyError, TypeError, ValueError) as e:
            raise PolicyError(f"Policy sai cấu trúc: {e!r}") from e
        policy._validate()
        return policy

    def to_dict(self) -> Dict[str, Any]:
        """Bản sao dict gốc (dùng để tạo biến thể policy trong test hoặc nạp vào checker)."""
        return copy.deepcopy(self.raw)

    # ---- kiểm tra ----
    def _validate(self) -> None:
        if self.default_decision != "DENY":
            raise PolicyError("default_decision phải là DENY (fail-safe)")
        for h in self.protected_hosts:
            _ip(h, "protected_hosts")
        for name, ip in self.addresses.items():
            _ip(ip, f"addresses[{name}]")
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
                self.warnings.append(f"Action {spec.id}: target '{spec.target}' chưa có trong addresses")


# ---- hàm phụ ----
def _ip(value: str, where: str):
    try:
        return ipaddress.ip_address(value)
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
