"""Network State & Telemetry Simulator: MITRE ATT&CK + RFC 9293 / RFC 9110.

Hiệu chỉnh theo `config/experiment.yaml` (môi trường A mới, 2026-12-27):
  - Counter observation đặt TRƯỚC drop (`pre_drop_slots`).
  - Mitigation đo bằng lưu lượng tấn công SAU drop tới web (`post_drop`).
  - SYN flood (RFC 9293): tăng mạnh conntrack & half_open_ratio nhưng SYN cookies giữ web sống (gate 0/6).
  - HTTP flood (RFC 9110): gây CPU contention trên web (0.35 CPU), đẩy latency_p95 lên 430–1800ms và mất 12–54% request benign.
  - rate_limit (150 pps): cắt mạnh flood/scan (~72% HTTP flood) nhưng hầu như vô hại với benign chuẩn (<5%).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from .calibration import SimCalibration


class NetworkTelemetrySim:
    """Mô phỏng chuyển tiếp trạng thái tầng mạng sau mỗi bước Δt."""

    def __init__(self, calibration: Optional[SimCalibration] = None):
        self.cal = calibration or SimCalibration.from_files()

    def _post_drop_factor(self, slot_raw: Dict[str, Any], op: Optional[str], rate_limit_pps: float) -> float:
        if op == "block":
            return 0.0
        if op == "rate_limit":
            pkt = max(1e-6, float(slot_raw["pkt_rate"]))
            if slot_raw["is_attack_active"]:
                if slot_raw["attack_type"] == "http_flood":
                    return float(np.clip(rate_limit_pps / max(pkt, rate_limit_pps) * 3.5, 0.22, 0.45))
                return float(np.clip(rate_limit_pps / pkt, 0.01, 1.0))
            if pkt <= rate_limit_pps:
                return 0.98
            return float(np.clip(rate_limit_pps / pkt, 0.20, 0.98))
        return 1.0

    def advance(
        self,
        *,
        raw_traffic: Dict[str, Any],
        restrict_ops: Sequence[Optional[str]],
        rate_limit_pps: Optional[float] = None,
        web_isolated: bool = False,
        prober_blocked: bool = False,
        rng: np.random.Generator,
    ) -> Dict[str, Any]:
        cal = self.cal
        rl_pps = float(cal.rate_limit_pps if rate_limit_pps is None else rate_limit_pps)
        slots_raw = raw_traffic["slots"]
        flash_crowd = float(raw_traffic.get("flash_crowd_web_load", 0.0))

        pre_drop_slots: List[Dict[str, float]] = []
        attack_noop_total = 0.0
        attack_to_web_total = 0.0
        benign_baseline_req = 0.0
        benign_passing_req = 0.0

        http_flood_load = 0.0
        conntrack = 25.0
        half_open = 0.0
        total_new_conn = 0.0

        for i, s in enumerate(slots_raw):
            pre_drop_slots.append({
                "pkt_rate": float(s["pkt_rate"]),
                "new_conn_rate": float(s["new_conn_rate"]),
            })
            op = restrict_ops[i]
            pass_ratio = self._post_drop_factor(s, op, rl_pps)

            if s["is_attack_active"]:
                at = s["attack_type"]
                if at == "http_flood":
                    atk_metric_raw = float(s["attack_req_rate"])
                    atk_metric_pass = atk_metric_raw * pass_ratio
                    lvl = int(s["intensity"])
                    prof = cal.http_flood_levels.get(lvl) or next(iter(cal.http_flood_levels.values()))
                    lost_mid = 0.5 * sum(prof.benign_lost_pct_span) / 100.0
                    http_flood_load += lost_mid * pass_ratio
                    conntrack += prof.conntrack_max * pass_ratio
                elif at == "syn_flood":
                    atk_metric_raw = float(s["pkt_rate"])
                    atk_metric_pass = atk_metric_raw * pass_ratio
                    lvl = int(s["intensity"])
                    prof = cal.syn_flood_levels.get(lvl) or next(iter(cal.syn_flood_levels.values()))
                    conntrack += prof.conntrack_max * pass_ratio
                    half_open += float(s["new_conn_rate"]) * pass_ratio * float(s["syn_share"])
                else:  # port_scan
                    atk_metric_raw = float(s["pkt_rate"])
                    atk_metric_pass = atk_metric_raw * pass_ratio
                    conntrack += cal.port_scan_profile.conntrack_max * pass_ratio
                    half_open += float(s["new_conn_rate"]) * pass_ratio * 0.5

                attack_noop_total += atk_metric_raw
                attack_to_web_total += atk_metric_pass
                total_new_conn += float(s["new_conn_rate"]) * pass_ratio
            else:
                b_req = float(s["benign_req_rate"])
                if b_req > 0.0:
                    benign_baseline_req += b_req
                    benign_passing_req += b_req * pass_ratio
                    total_new_conn += float(s["new_conn_rate"]) * pass_ratio

        web_overload = float(np.clip(http_flood_load + flash_crowd, 0.0, 0.95))

        if web_isolated or prober_blocked:
            http_success_rate = 0.0
            latency_p95 = 2000.0
            web_benign_survival = 0.0
        else:
            # Sửa O25: nền rảnh dựa theo prober (3.4..5.0ms), khi HTTP flood tăng theo quá tải web
            base_lat = float(rng.uniform(*cal.probe_idle_p95_ms_span))
            extra_lat = 2700.0 * (web_overload ** 1.15) * float(rng.normal(1.0, 0.05))
            latency_p95 = float(np.clip(base_lat + extra_lat, 1.0, 2000.0))

            if web_overload <= 0.65:
                http_success_rate = float(np.clip(1.0 - max(0.0, web_overload - 0.55) * 0.25, 0.96, 1.0))
            else:
                http_success_rate = float(np.clip(0.975 - (web_overload - 0.65) * 1.6, 0.2, 0.98))

            web_benign_survival = float(np.clip(1.0 - web_overload, 0.05, 1.0))

        mitigation_ratio = (
            float(np.clip(1.0 - (attack_to_web_total / attack_noop_total), 0.0, 1.0))
            if attack_noop_total > 0.0
            else 0.0
        )

        if benign_baseline_req > 0.0:
            benign_good = benign_passing_req * web_benign_survival
            benign_lost_share = float(np.clip(1.0 - (benign_good / benign_baseline_req), 0.0, 1.0))
        else:
            benign_lost_share = 0.0

        half_open_ratio = float(np.clip(half_open / max(1.0, total_new_conn), 0.0, 1.0))

        return {
            "pre_drop_slots": pre_drop_slots,
            "web": {
                "http_success_rate": http_success_rate,
                "latency_p95": latency_p95,
            },
            "mitigation_ratio": mitigation_ratio,
            "benign_lost_share": benign_lost_share,
            "conntrack": float(conntrack),
            "half_open_ratio": half_open_ratio,
            "attack_active": attack_noop_total > 0.0,
            "ground_truth": {
                "slot_roles": [s["role"] for s in slots_raw],
                "slot_attack_types": [s["attack_type"] for s in slots_raw],
                "attack_active_slots": [i for i, s in enumerate(slots_raw) if s["is_attack_active"]],
                "attack_noop_total": attack_noop_total,
                "attack_to_web_total": attack_to_web_total,
                "web_overload": web_overload,
            },
        }
