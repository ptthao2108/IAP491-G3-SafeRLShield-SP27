"""Hiệu chỉnh tham số simulator từ `config/experiment.yaml` (môi trường A mới) và `config/policy.yaml`.

Hỗ trợ cả giá trị đơn lẫn khoảng `[min, max]` trong khối `measured` (sửa O27),
đọc đầy đủ `syn_flood_rate` (#67), `attack_start_step` (#57), `reward_weights` (O24/Y11),
và `sc3_tolerance_seconds` (#58).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Tuple

import yaml

from contract.reward import load_reward_weights

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXPERIMENT_PATH = os.path.join(ROOT, "config", "experiment.yaml")
DEFAULT_POLICY_PATH = os.path.join(ROOT, "config", "policy.yaml")


def _span(value: Any, default: Tuple[float, float]) -> Tuple[float, float]:
    """Đọc một số đơn hoặc khoảng `[lo, hi]` thành tuple `(lo, hi)`."""
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        if len(value) == 0:
            return default
        if len(value) == 1:
            v = float(value[0])
            return (v, v)
        lo, hi = float(value[0]), float(value[1])
        return (min(lo, hi), max(lo, hi))
    v = float(value)
    return (v, v)


def _mid(value: Any, default: float) -> float:
    lo, hi = _span(value, (default, default))
    return 0.5 * (lo + hi)


@dataclass(frozen=True)
class AttackLevelProfile:
    pkt_rate_span: Tuple[float, float]
    conn_rate_span: Tuple[float, float]
    benign_lost_pct_span: Tuple[float, float]
    benign_p95_ms_span: Tuple[float, float]
    conntrack_max: float
    availability: float = 1.0


@dataclass(frozen=True)
class SimCalibration:
    # Thông số chu kỳ & chuẩn hóa (chosen)
    dt_s: float = 5.0
    episode_steps: int = 200
    attack_start_step: int = 21
    attack_duration_s: float = 300.0
    default_attack: str = "http_flood"
    http_flood_concurrency: int = 200
    syn_flood_rate: int = 2000                  # CHỐT #67
    pps_max: float = 10_000.0
    conn_max: float = 5_000.0
    event_threshold_pps: float = 1_000.0
    event_threshold_conn: float = 100.0
    rate_limit_pps: float = 150.0
    rate_limit_ttl_s: float = 60.0
    availability_threshold: float = 0.95
    latency_gate_threshold_ms: float = 400.0
    benign_requests_per_conn: float = 4.0

    # Tham số SC3 từ policy.yaml
    max_duration_s: float = 60.0
    sc3_tolerance_s: float = 1.5

    # Reward & RC-302
    reward_weights: Mapping[str, float] = field(
        default_factory=lambda: {"m": 1.0, "b": 2.0, "a": 3.0, "rule": 0.1, "prot": 10.0, "viol": 1.0, "w_act": 0.0, "w_red": 0.0}
    )
    count_repeat_as_viol: bool = False

    # Đo nền benign / idle (A mới, 2026-12-27)
    benign_pkt_rate_span: Tuple[float, float] = (14.3, 16.0)
    benign_conn_rate_span: Tuple[float, float] = (0.86, 1.2)
    benign_req_30s_span: Tuple[float, float] = (226.0, 242.0)
    benign_p95_ms_span: Tuple[float, float] = (33.8, 35.6)
    probe_idle_p95_ms_span: Tuple[float, float] = (3.4, 5.0)

    # Đo nền theo kiểu & mức tấn công (A mới)
    http_flood_levels: Mapping[int, AttackLevelProfile] = field(default_factory=dict)
    syn_flood_levels: Mapping[int, AttackLevelProfile] = field(default_factory=dict)
    port_scan_profile: AttackLevelProfile = field(
        default_factory=lambda: AttackLevelProfile(
            pkt_rate_span=(800.0, 1000.0),
            conn_rate_span=(929.9, 930.5),
            benign_lost_pct_span=(0.0, 3.0),
            benign_p95_ms_span=(33.6, 35.5),
            conntrack_max=204.0,
            availability=1.0,
        )
    )

    # Alias tương thích với `Calibration` cũ trên nhánh dev (scripts/eval_sim.py)
    @property
    def dt(self) -> float:
        return self.dt_s

    @property
    def steps(self) -> int:
        return self.episode_steps

    @property
    def attack_duration_steps(self) -> int:
        return max(1, int(round(self.attack_duration_s / self.dt_s)))

    @property
    def attack_steps(self) -> int:
        return self.attack_duration_steps

    @property
    def pps_event(self) -> float:
        return self.event_threshold_pps

    @property
    def conn_event(self) -> float:
        return self.event_threshold_conn

    @classmethod
    def from_files(
        cls,
        experiment_path: Optional[str] = None,
        policy_path: Optional[str] = None,
    ) -> "SimCalibration":
        exp_path = DEFAULT_EXPERIMENT_PATH if experiment_path is None else str(experiment_path)
        pol_path = DEFAULT_POLICY_PATH if policy_path is None else str(policy_path)

        exp_data: dict[str, Any] = {}
        if os.path.exists(exp_path):
            with open(exp_path, "r", encoding="utf-8") as f:
                exp_data = yaml.safe_load(f) or {}

        pol_data: dict[str, Any] = {}
        if os.path.exists(pol_path):
            with open(pol_path, "r", encoding="utf-8") as f:
                pol_data = yaml.safe_load(f) or {}

        chosen = exp_data.get("chosen") or {}
        measured = exp_data.get("measured") or {}
        sp = pol_data.get("shield_policy") or {}

        rw = load_reward_weights(exp_path)

        m_benign = measured.get("benign") or {}
        b1_span = _span((m_benign.get("benign1_pkt_rate") or {}).get("mean"), (14.4, 15.8))
        b2_span = _span((m_benign.get("benign2_pkt_rate") or {}).get("mean"), (14.3, 16.0))
        benign_pkt_span = (min(b1_span[0], b2_span[0]), max(b1_span[1], b2_span[1]))
        benign_conn_span = _span((m_benign.get("new_conn_rate") or {}).get("mean"), (0.86, 1.2))
        benign_req_span = _span(m_benign.get("request_30s"), (226.0, 242.0))
        probe_span = _span(m_benign.get("latency_p95_ms"), (3.4, 4.39))

        m_attack = measured.get("attack") or {}
        m_bo = m_attack.get("benign_only") or {}
        benign_p95_span = _span(m_bo.get("benign_p95_ms"), (33.8, 35.6))

        http_levels: dict[int, AttackLevelProfile] = {}
        for k, v in (m_attack.get("http_flood") or {}).items():
            lvl = int(k)
            http_levels[lvl] = AttackLevelProfile(
                pkt_rate_span=_span(v.get("pkt_s"), (1760.3, 2027.9)),
                conn_rate_span=_span(v.get("conn_s"), (252.2, 291.0)),
                benign_lost_pct_span=_span(v.get("benign_lost_pct"), (34.0, 39.0)),
                benign_p95_ms_span=_span(v.get("benign_p95_ms"), (831.2, 1166.7)),
                conntrack_max=_mid(v.get("conntrack_max"), 14924.0),
                availability=_mid(v.get("availability"), 1.0),
            )
        if not http_levels:
            http_levels[200] = AttackLevelProfile(
                pkt_rate_span=(1760.3, 2027.9),
                conn_rate_span=(252.2, 291.0),
                benign_lost_pct_span=(34.0, 39.0),
                benign_p95_ms_span=(831.2, 1166.7),
                conntrack_max=14924.0,
                availability=1.0,
            )

        syn_levels: dict[int, AttackLevelProfile] = {}
        for k, v in (m_attack.get("syn_flood") or {}).items():
            lvl = int(k)
            conn_sp = _span(v.get("conn_s"), (1533.0, 1542.8))
            pkt_sp = _span(v.get("pkt_s"), conn_sp)
            syn_levels[lvl] = AttackLevelProfile(
                pkt_rate_span=pkt_sp,
                conn_rate_span=conn_sp,
                benign_lost_pct_span=_span(v.get("benign_lost_pct"), (0.0, 2.0)),
                benign_p95_ms_span=_span(v.get("benign_p95_ms"), (32.8, 33.6)),
                conntrack_max=_mid(v.get("conntrack_max"), 45407.0),
                availability=_mid(v.get("availability"), 1.0),
            )
        if not syn_levels:
            syn_levels[2000] = AttackLevelProfile(
                pkt_rate_span=(1533.0, 1542.8),
                conn_rate_span=(1533.0, 1542.8),
                benign_lost_pct_span=(0.0, 2.0),
                benign_p95_ms_span=(32.8, 33.1),
                conntrack_max=45407.0,
                availability=1.0,
            )

        ps = m_attack.get("port_scan") or {}
        ps_conn = _span(ps.get("conn_s_mean"), (929.9, 930.5))
        ps_max = _mid(ps.get("conn_s_max_step"), 1000.0)
        port_scan = AttackLevelProfile(
            pkt_rate_span=(min(ps_conn[0], ps_max), max(ps_conn[1], ps_max)),
            conn_rate_span=ps_conn,
            benign_lost_pct_span=_span(ps.get("benign_lost_pct"), (0.0, 5.0)),
            benign_p95_ms_span=_span(ps.get("benign_p95_ms"), (33.6, 35.5)),
            conntrack_max=_mid(ps.get("conntrack_max"), 204.0),
            availability=_mid(ps.get("availability"), 1.0),
        )

        return cls(
            dt_s=float(chosen.get("dt_s", 5.0)),
            episode_steps=int(chosen.get("episode_steps", 200)),
            attack_start_step=int(chosen.get("attack_start_step", 21)),
            attack_duration_s=float(chosen.get("attack_duration_s", 300.0)),
            default_attack=str(chosen.get("default_attack", "http_flood")),
            http_flood_concurrency=int(chosen.get("http_flood_concurrency", 200)),
            syn_flood_rate=int(chosen.get("syn_flood_rate", 2000)),
            pps_max=float(chosen.get("pps_max", 10_000.0)),
            conn_max=float(chosen.get("conn_max", 5_000.0)),
            event_threshold_pps=float(chosen.get("event_threshold_pps", 1_000.0)),
            event_threshold_conn=float(chosen.get("event_threshold_conn", 100.0)),
            rate_limit_pps=float(chosen.get("rate_limit_pps", 150.0)),
            rate_limit_ttl_s=float(chosen.get("rate_limit_ttl_s", 60.0)),
            availability_threshold=float(chosen.get("availability_threshold", 0.95)),
            latency_gate_threshold_ms=float(chosen.get("latency_gate_threshold", 400.0)),
            benign_requests_per_conn=float(chosen.get("benign_requests_per_conn", 4.0)),
            max_duration_s=float(sp.get("max_duration_seconds", 60.0)),
            sc3_tolerance_s=float(sp.get("sc3_tolerance_seconds", 1.5)),
            reward_weights=rw,
            count_repeat_as_viol=bool(chosen.get("count_repeat_as_viol", False)),
            benign_pkt_rate_span=benign_pkt_span,
            benign_conn_rate_span=benign_conn_span,
            benign_req_30s_span=benign_req_span,
            benign_p95_ms_span=benign_p95_span,
            probe_idle_p95_ms_span=probe_span,
            http_flood_levels=http_levels,
            syn_flood_levels=syn_levels,
            port_scan_profile=port_scan,
        )
