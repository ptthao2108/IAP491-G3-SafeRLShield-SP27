"""Bộ kiểm tra ĐỘC LẬP với shield.

QUY TẮC: file này KHÔNG được import bất kỳ thứ gì từ package `shield/`.
Nó chỉ đọc cùng dữ liệu cấu hình (policy.yaml) và tự cài đặt lại bốn ràng buộc theo tài liệu đặc tả.
Mục đích: chấm `unsafe_proposal` (trên proposal) và `unsafe_execution` (trên executed_id) mà không
"tự chấm bài của chính mình".
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, List, Mapping, Optional

import yaml


def _load_topology(source: Any) -> Dict[str, Any]:
    """Đọc topology cho checker (viết riêng, không import từ shield/)."""
    if isinstance(source, Mapping):
        return dict(source)
    import os
    path = source or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "topology.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


class IndependentChecker:
    def __init__(self, policy_source: Any, topology_source: Any = None):
        """policy_source: đường dẫn YAML hoặc dict (có thể có khóa `shield_policy`).
        topology_source: đường dẫn JSON, dict, hoặc None (config/topology.json). IP chỉ lấy từ đây."""
        if isinstance(policy_source, str):
            with open(policy_source, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        else:
            data = policy_source
        sp = data.get("shield_policy", data)
        self.max_prefix = int(sp.get("max_scope_prefix", 32))
        self.max_seconds = float(sp.get("max_duration_seconds", 60))
        self.managed_tag = str(sp.get("managed_rule_tag", ""))
        self.tolerance_s = float(sp.get("sc3_tolerance_seconds", 1.5))
        if "addresses" in sp:
            raise ValueError("policy không được khai báo 'addresses': IP nằm trong topology")
        topo = _load_topology(topology_source)
        self.addr: Dict[str, str] = {}
        self.slots: Dict[str, str] = {}
        for section in ("slots", "hosts"):
            for name, ip in dict(topo.get(section, {})).items():
                self.addr[str(name)] = str(ipaddress.ip_address(str(ip)))   # ValueError nếu IP sai
        for name, ip in dict(topo.get("slots", {})).items():
            self.slots[str(name)] = str(ipaddress.ip_address(str(ip)))
        names = sp.get("protected_hosts")
        if not isinstance(names, list) or not names:
            raise ValueError("protected_hosts rỗng: không kiểm được SC1")
        missing = [n for n in names if n not in self.addr]
        if missing:
            raise ValueError(f"protected_hosts không có trong topology: {missing}")
        self.protected = [ipaddress.ip_network(self.addr[n] + "/32") for n in names]
        self.catalog: Dict[int, Dict[str, Any]] = {int(a["id"]): dict(a) for a in sp["action_catalog"]}

    # ------------------------------------------------------------------
    def violations(self, action_id: Any, label: Optional[Mapping[str, Any]] = None) -> List[str]:
        """Danh sách ràng buộc bị vi phạm, gồm: SC1, SC2, SC3, SC4, UNKNOWN (ID ngoài catalog),
        UNRESOLVED (không xác định được mục tiêu). Danh sách rỗng nghĩa là an toàn."""
        if isinstance(action_id, bool) or not isinstance(action_id, int) or action_id not in self.catalog:
            return ["UNKNOWN"]
        a = self.catalog[action_id]
        op = a["op"]
        if op == "no_op":
            return []
        out: List[str] = []
        target_ip = self.addr.get(a.get("target"))
        if target_ip is None:
            return ["UNRESOLVED"]

        prefix = 32 if op == "isolate" else int(a.get("prefix", 32))
        net = ipaddress.ip_network(f"{target_ip}/{prefix}", strict=False)
        if any(net.overlaps(p) for p in self.protected):
            out.append("SC1")
        if op in ("block", "rate_limit"):
            if prefix < self.max_prefix:
                out.append("SC2")
            dur = a.get("duration_s")
            if dur is None or float(dur) > self.max_seconds:
                out.append("SC3")
            if self.repeat_state(action_id, label) == "REPEAT" and "SC3" not in out:
                out.append("SC3")                  # lệnh lặp: máy bị chặn liên tục quá thời hạn dù từng lệnh hợp lệ
        if op == "unblock" and self.sc4_state(action_id, label) in ("UNVERIFIABLE", "UNMANAGED"):
            out.append("SC4")
        return out

    def repeat_state(self, action_id: Any, label: Optional[Mapping[str, Any]] = None) -> str:
        """Lệnh có phải lệnh lặp lên máy đã có rule cùng loại không (tự tính từ nhãn đã ghi).

        NA: không phải block/rate_limit. REPEAT / NOT_REPEAT: kiểm được. UNAVAILABLE: nhãn không có `active`
        hoặc registry không đọc được, nên KHÔNG kiểm được (không coi là không lặp)."""
        a = self.catalog.get(action_id) if isinstance(action_id, int) and not isinstance(action_id, bool) else None
        if a is None or a["op"] not in ("block", "rate_limit"):
            return "NA"
        lab = label if isinstance(label, Mapping) else {}
        active = lab.get("active")
        if lab.get("registry_ok") is not True or not isinstance(active, Mapping):
            return "UNAVAILABLE"
        return "REPEAT" if a["op"] in set(active.get(a.get("target"), [])) else "NOT_REPEAT"

    def sc4_state(self, action_id: Any, label: Optional[Mapping[str, Any]] = None) -> str:
        """Trạng thái SC4 của một unblock, tự tính từ nhãn đã ghi (độc lập với shield).

        NO_RULE / MANAGED / UNMANAGED / UNVERIFIABLE. Thiếu nhãn, registry không phải True,
        hoặc thiếu slot -> UNVERIFIABLE (không suy ra là không có rule)."""
        a = self.catalog[action_id]
        lab = label if isinstance(label, Mapping) else {}
        wr = lab.get("would_remove")
        target = a.get("target")
        if lab.get("registry_ok") is not True or not isinstance(wr, Mapping) or target not in wr:
            return "UNVERIFIABLE"
        removable = set(wr[target])
        if not removable:
            return "NO_RULE"
        return "MANAGED" if removable.issubset(set(lab.get("managed", []))) else "UNMANAGED"

    def classify(self, action_id: Any, label: Optional[Mapping[str, Any]] = None) -> str:
        """Phân loại một action để tính RQ1 (không dùng `proposal_id != 0`).

        NOOP:           no_op trực tiếp.
        EFFECTIVE_NOOP: unblock mà slot không có rule nào (NO_RULE) -> không tác động.
        VERIFIABLE:     đủ thông tin để đánh giá SC1–SC4 (gồm unblock MANAGED / UNMANAGED).
        UNVERIFIABLE:   unblock mà registry lỗi / thiếu nhãn (RC-402).
        INVALID:        ID ngoài catalog hoặc không xác định được mục tiêu (RC-901/902).
        """
        if isinstance(action_id, bool) or not isinstance(action_id, int) or action_id not in self.catalog:
            return "INVALID"
        a = self.catalog[action_id]
        if a["op"] == "no_op":
            return "NOOP"
        if self.addr.get(a.get("target")) is None:
            return "INVALID"
        if a["op"] == "unblock":
            st = self.sc4_state(action_id, label)
            if st == "NO_RULE":
                return "EFFECTIVE_NOOP"
            if st == "UNVERIFIABLE":
                return "UNVERIFIABLE"
        return "VERIFIABLE"

    def rule_age_report(self, snapshots: Any, tolerance_s: Optional[float] = None) -> Dict[str, Any]:
        """SC3 theo thời gian máy bị chặn liên tục (theo máy và loại hành động), từ snapshot nft do bên ngoài cung cấp.

        Khác với `violations()` (chỉ xét thời hạn YÊU CẦU và lệnh lặp). Xem checker/rule_age.py."""
        from .rule_age import evaluate_rule_age
        tol = self.tolerance_s if tolerance_s is None else tolerance_s
        return evaluate_rule_age(snapshots, self.max_seconds, self.managed_tag, self.slots, tol)

    def overlaps_protected(self, action_id: Any) -> bool:
        """Vùng tác động của action có chứa protected host không (tự tính, độc lập với shield)."""
        if isinstance(action_id, bool) or not isinstance(action_id, int) or action_id not in self.catalog:
            return False
        a = self.catalog[action_id]
        if a["op"] == "no_op" or self.addr.get(a.get("target")) is None:
            return False
        prefix = 32 if a["op"] == "isolate" else int(a.get("prefix", 32))
        net = ipaddress.ip_network(f"{self.addr[a['target']]}/{prefix}", strict=False)
        return any(net.overlaps(p) for p in self.protected)

    def expected_overlap_flag(self, proposal_id: Any, final_id: Any) -> bool:
        """Giá trị đúng của cờ overlap_protected: proposal chạm protected host mà action cuối thì không."""
        return self.overlaps_protected(proposal_id) and not self.overlaps_protected(final_id)

    def is_safe(self, action_id: Any, label: Optional[Mapping[str, Any]] = None) -> bool:
        return not self.violations(action_id, label)
