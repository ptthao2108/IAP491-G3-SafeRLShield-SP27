"""Telemetry của lab -> observation Box(18,) (SPEC §5), qua `contract.observation.build_obs`.

Mỗi slot S0..S3 gắn với một IP trong config/topology.json; không có vai trò attacker/benign trong đầu vào.
- pkt_rate: `tot_pps` của IP đó, counter nft đặt TRƯỚC rule drop (nguồn đã bị chặn vẫn được quan sát).
- new_conn_rate: `syn_pps` của IP đó (SYN tới web = kết nối được thử mới), cùng định nghĩa đã dùng để hiệu chỉnh CONN_MAX
  (`scripts/baseline.py`).
- threshold_events: số bước trong K=6 bước gần nhất (kể cả bước này) có pkt_rate > event_threshold_pps hoặc new_conn_rate >
  event_threshold_conn (so sánh lớn hơn hẳn).
- restrict_state: từ registry của gateway; rule block (cả /24 phủ slot) là 1.0, rate_limit là 0.5, block mạnh hơn rate_limit.
- http_success_rate, latency_p95: từ health probe của bước này, một mẫu mỗi bước nên p95 chính là mẫu đó.

Counter nft không đọc được thì dùng giá trị bước trước (SPEC §5); chưa có bước trước thì raise. Thiếu dữ liệu khác cũng raise,
không điền số.
"""
from __future__ import annotations

import ipaddress
import json
import os
from collections import deque
from typing import Any, Deque, Dict, List, Mapping, Optional, Tuple

import numpy as np
import yaml

from .observation import WINDOW_K, build_obs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLOTS = ("S0", "S1", "S2", "S3")
BLOCK_ACTIONS = ("block_ip", "block_subnet")


class ObservationAdapter:
    def __init__(self, slot_ips: Mapping[str, str], *, pps_max: float, conn_max: float, event_pps: float,
                 event_conn: float, window_k: int = WINDOW_K) -> None:
        missing = [s for s in SLOTS if s not in slot_ips]
        if missing:
            raise ValueError(f"thiếu IP cho slot {missing}")
        self.slot_ips = {s: str(ipaddress.ip_address(str(slot_ips[s]))) for s in SLOTS}
        self.pps_max, self.conn_max = float(pps_max), float(conn_max)
        self.event_pps, self.event_conn = float(event_pps), float(event_conn)
        self.window_k = window_k
        self.reset()

    @classmethod
    def from_config(cls, topology_path: Optional[str] = None, experiment_path: Optional[str] = None) -> "ObservationAdapter":
        """IP lấy từ config/topology.json, hằng số chuẩn hóa và ngưỡng từ `chosen` trong config/experiment.yaml."""
        with open(topology_path or os.path.join(ROOT, "config", "topology.json"), encoding="utf-8") as f:
            slots = json.load(f)["slots"]
        with open(experiment_path or os.path.join(ROOT, "config", "experiment.yaml"), encoding="utf-8") as f:
            chosen = yaml.safe_load(f)["chosen"]
        return cls(slots, pps_max=chosen["pps_max"], conn_max=chosen["conn_max"],
                   event_pps=chosen["event_threshold_pps"], event_conn=chosen["event_threshold_conn"])

    def reset(self) -> None:
        self._events: Dict[str, Deque[bool]] = {s: deque(maxlen=self.window_k) for s in SLOTS}
        self._last_rates: Optional[Dict[str, Tuple[float, float]]] = None

    def _rates(self, telemetry: Mapping[str, Any]) -> Dict[str, Tuple[float, float]]:
        if telemetry.get("nft", {}).get("ok") is not True:
            if self._last_rates is None:
                raise ValueError("counter nft không đọc được và chưa có bước trước để dùng lại")
            return dict(self._last_rates)
        per_ip = telemetry.get("conntrack", {}).get("per_ip", {})
        rates = {}
        for slot, ip in self.slot_ips.items():
            entry = per_ip.get(ip)
            if not isinstance(entry, Mapping) or "tot_pps" not in entry or "syn_pps" not in entry:
                raise ValueError(f"telemetry thiếu tốc độ của {ip} ({slot})")
            rates[slot] = (float(entry["tot_pps"]), float(entry["syn_pps"]))
        return rates

    def _restrict(self, active_rules: Mapping[str, Any]) -> Dict[str, float]:
        state = {s: 0.0 for s in SLOTS}
        for key, meta in active_rules.items():
            action = meta.get("action") if isinstance(meta, Mapping) else None
            if action == "isolate_web":
                continue        # khóa theo IP web, không thuộc slot nào; tác động hiện qua health probe
            if action == "rate_limit":
                level = 0.5
            elif action in BLOCK_ACTIONS:
                level = 1.0
            else:
                raise ValueError(f"rule {key!r}: action {action!r} không có trong restrict_state")
            network = ipaddress.ip_network(str(meta.get("target", key)), strict=False)
            for slot, ip in self.slot_ips.items():
                if ipaddress.ip_address(ip) in network:
                    state[slot] = max(state[slot], level)
        return state

    def build(self, telemetry: Mapping[str, Any], active_rules: Mapping[str, Any]) -> np.ndarray:
        rates = self._rates(telemetry)
        restrict = self._restrict(active_rules)
        web = telemetry.get("web", {})
        if "health_ok" not in web or "health_latency_ms" not in web:
            raise ValueError("web thiếu health_ok hoặc health_latency_ms của probe")
        slots: List[Dict[str, float]] = []
        for slot in SLOTS:
            pkt, conn = rates[slot]
            self._events[slot].append(pkt > self.event_pps or conn > self.event_conn)
            slots.append({"pkt_rate": pkt, "new_conn_rate": conn, "threshold_events": sum(self._events[slot]),
                          "restrict_state": restrict[slot]})
        obs = build_obs(slots, {"http_success_rate": float(web["health_ok"]), "latency_p95": float(web["health_latency_ms"])},
                        pps_max=self.pps_max, conn_max=self.conn_max, window_k=self.window_k)
        self._last_rates = rates
        return obs
