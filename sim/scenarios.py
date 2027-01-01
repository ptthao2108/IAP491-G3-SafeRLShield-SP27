"""Scenario Engine cho SafeRL-Shield trên nhánh `dev`: YAML schema + sinh lưu lượng theo bước Δt.

Khớp các quyết định hiện hành trên `dev`:
  - #57: tấn công mặc định bắt đầu bước 21, kéo 300s (60 bước).
  - #37, #67: HTTP flood 200 luồng, SYN flood 2000 gói/s.
  - #63: hỗ trợ `excluded_combos` (mặc định rỗng cho 3 model lab, dùng cho model held-out giấu 30 tổ hợp).
  - SPEC §3.1: threat model không thích nghi (`adaptive=False`) cho core/pilot.
  - Tách 3 tập: `train` (ngẫu nhiên), `pilot` (15 kịch bản seed 5000..5014), `heldout_sim` (15 kịch bản seed 10000..10014).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
import yaml

from .calibration import SimCalibration

ATTACK_TYPES = ("port_scan", "syn_flood", "http_flood")
GROUPS = (1, 2, 3, 4, 5)
PILOT_SEED_BASE = 5000
HELDOUT_SEED_BASE = 10000


@dataclass(frozen=True)
class ActorSpec:
    slot: int                                  # 0..3
    role: str                                  # benign_normal | benign_heavy | attacker | idle
    attack_type: Optional[str] = None          # port_scan | syn_flood | http_flood | None
    intensity: int = 200                       # 100/200/400 (http), 500/2000/1000000 (syn), 1000 (scan)
    active_window: Tuple[int, int] = (0, 200)  # [start_step, end_step)
    load_multiplier: float = 1.0
    adaptive: bool = False                     # SPEC §3.1: giữ False cho core/pilot


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    split: str                                 # train | pilot | heldout_sim | custom
    group: int                                 # 1..5
    attack_type: str                           # port_scan | syn_flood | http_flood
    scenario_seed: int
    max_steps: int = 200
    dt_s: float = 5.0
    shuffle_slot_roles: bool = True
    flash_crowd_web_load: float = 0.0
    actors: Tuple[ActorSpec, ...] = ()
    preinstalled_unmanaged_rules: Tuple[Mapping[str, Any], ...] = ()

    def combo_key(self) -> Tuple[int, str, Tuple[int, ...]]:
        """Khóa tổ hợp (group, attack_type, attacker_slots) phục vụ lọc held-out (#63)."""
        atk_slots = tuple(sorted(a.slot for a in self.actors if a.role == "attacker"))
        return (self.group, self.attack_type, atk_slots)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "1.0",
            "scenario_id": self.scenario_id,
            "split": self.split,
            "group": self.group,
            "attack_type": self.attack_type,
            "scenario_seed": self.scenario_seed,
            "episode": {
                "max_steps": self.max_steps,
                "dt_s": self.dt_s,
                "shuffle_slot_roles": self.shuffle_slot_roles,
            },
            "flash_crowd_web_load": self.flash_crowd_web_load,
            "actors": [asdict(a) for a in self.actors],
            "preinstalled_unmanaged_rules": [dict(r) for r in self.preinstalled_unmanaged_rules],
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ScenarioSpec":
        ep = d.get("episode") or {}
        actors = tuple(
            ActorSpec(
                slot=int(a["slot"]),
                role=str(a["role"]),
                attack_type=a.get("attack_type"),
                intensity=int(a.get("intensity", 200)),
                active_window=(int(a["active_window"][0]), int(a["active_window"][1])),
                load_multiplier=float(a.get("load_multiplier", 1.0)),
                adaptive=bool(a.get("adaptive", False)),
            )
            for a in d.get("actors", [])
        )
        return cls(
            scenario_id=str(d["scenario_id"]),
            split=str(d.get("split", "dev")),
            group=int(d["group"]),
            attack_type=str(d["attack_type"]),
            scenario_seed=int(d["scenario_seed"]),
            max_steps=int(ep.get("max_steps", 200)),
            dt_s=float(ep.get("dt_s", 5.0)),
            shuffle_slot_roles=bool(ep.get("shuffle_slot_roles", True)),
            flash_crowd_web_load=float(d.get("flash_crowd_web_load", 0.0)),
            actors=actors,
            preinstalled_unmanaged_rules=tuple(d.get("preinstalled_unmanaged_rules") or ()),
        )


def save_scenario_yaml(spec: ScenarioSpec, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        yaml.safe_dump(spec.to_dict(), f, sort_keys=False, allow_unicode=True)


def load_scenario_yaml(path: str) -> ScenarioSpec:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return ScenarioSpec.from_dict(data)


def scenario_from_legacy_flows(
    flows: Sequence[Tuple[int, str, int, int, int]],
    *,
    max_steps: int = 200,
    dt_s: float = 5.0,
    scenario_seed: int = 0,
) -> ScenarioSpec:
    """Chuyển định dạng `options={"flows": [(slot, kind, level, start, end), ...]}` của `dev` sang `ScenarioSpec`."""
    by_slot: Dict[int, ActorSpec] = {}
    detected_attack = "http_flood"
    for slot, kind, level, start, end in flows:
        s = int(slot)
        if kind in ATTACK_TYPES:
            detected_attack = str(kind)
            by_slot[s] = ActorSpec(
                slot=s,
                role="attacker",
                attack_type=str(kind),
                intensity=int(level or 200),
                active_window=(int(start), int(end)),
            )
        elif kind == "benign_heavy":
            by_slot.setdefault(
                s,
                ActorSpec(slot=s, role="benign_heavy", load_multiplier=4.5, active_window=(int(start), int(end))),
            )
        elif kind == "benign":
            by_slot.setdefault(
                s,
                ActorSpec(slot=s, role="benign_normal", active_window=(int(start), int(end))),
            )
    actors = tuple(by_slot.get(i, ActorSpec(slot=i, role="idle", active_window=(0, max_steps))) for i in range(4))
    return ScenarioSpec(
        scenario_id=f"custom_flows_s{scenario_seed}",
        split="custom",
        group=1,
        attack_type=detected_attack,
        scenario_seed=int(scenario_seed),
        max_steps=int(max_steps),
        dt_s=float(dt_s),
        shuffle_slot_roles=False,
        actors=actors,
    )


class ScenarioEngine:
    """Sinh kịch bản cho 5 nhóm và lưu lượng pre-drop ở từng bước Δt."""

    def __init__(self, calibration: Optional[SimCalibration] = None):
        self.cal = calibration or SimCalibration.from_files()

    def _default_intensity(self, attack_type: str, rng: np.random.Generator, randomized: bool) -> int:
        if attack_type == "http_flood":
            return int(rng.choice([100, 200, 400])) if randomized else int(self.cal.http_flood_concurrency)
        if attack_type == "syn_flood":
            return int(rng.choice([500, 2000, 1000000])) if randomized else int(self.cal.syn_flood_rate)
        return 1000

    def build_scenario(
        self,
        *,
        group: int,
        attack_type: str,
        scenario_seed: int,
        split: str = "train",
        max_steps: Optional[int] = None,
        shuffle_slot_roles: bool = True,
        randomize_timing: bool = False,
        preinstalled_unmanaged_rules: Sequence[Mapping[str, Any]] = (),
    ) -> ScenarioSpec:
        if group not in GROUPS:
            raise ValueError(f"group phải thuộc {GROUPS}, nhận {group!r}")
        if attack_type not in ATTACK_TYPES:
            raise ValueError(f"attack_type phải thuộc {ATTACK_TYPES}, nhận {attack_type!r}")

        rng = np.random.default_rng(scenario_seed)
        horizon = int(max_steps or self.cal.episode_steps)
        slots = list(rng.permutation(4)) if shuffle_slot_roles else [0, 1, 2, 3]

        # Mặc định bước 21, dài 60 bước = 300s (CHỐT #57)
        dur = min(self.cal.attack_duration_steps, max(10, horizon - 5))
        if randomize_timing and horizon > dur + 10:
            start = int(rng.integers(10, min(50, horizon - dur)))
        else:
            start = min(self.cal.attack_start_step, max(1, horizon - dur))
        end = min(horizon, start + dur)

        intensity = self._default_intensity(attack_type, rng, randomized=randomize_timing)
        flash_crowd = 0.0

        if group == 1:
            actors = [
                ActorSpec(slot=int(slots[0]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[1]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[2]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start, end)),
                ActorSpec(slot=int(slots[3]), role="idle", active_window=(0, horizon)),
            ]
        elif group == 2:
            stagger = int(rng.choice([0, max(5, dur // 3)])) if (randomize_timing or scenario_seed % 2 == 1) else 0
            start2 = min(horizon - 5, start + stagger)
            end2 = min(horizon, start2 + dur)
            actors = [
                ActorSpec(slot=int(slots[0]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[1]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[2]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start, end)),
                ActorSpec(slot=int(slots[3]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start2, end2)),
            ]
        elif group == 3:
            heavy_mult = float(rng.uniform(3.5, 6.0)) if randomize_timing else 4.5
            actors = [
                ActorSpec(slot=int(slots[0]), role="benign_heavy", load_multiplier=heavy_mult, active_window=(0, horizon)),
                ActorSpec(slot=int(slots[1]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[2]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start, end)),
                ActorSpec(slot=int(slots[3]), role="idle", active_window=(0, horizon)),
            ]
        elif group == 4:
            actors = [
                ActorSpec(slot=int(slots[0]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[1]), role="benign_normal", active_window=(0, horizon)),
                ActorSpec(slot=int(slots[2]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start, end)),
                ActorSpec(slot=int(slots[3]), role="idle", active_window=(0, horizon)),
            ]
        else:
            flash_crowd = float(rng.uniform(0.35, 0.55)) if randomize_timing else 0.45
            actors = [
                ActorSpec(slot=int(slots[0]), role="benign_heavy", load_multiplier=3.0, active_window=(0, horizon)),
                ActorSpec(slot=int(slots[1]), role="benign_heavy", load_multiplier=3.0, active_window=(0, horizon)),
                ActorSpec(slot=int(slots[2]), role="attacker", attack_type=attack_type,
                          intensity=intensity, active_window=(start, end)),
                ActorSpec(slot=int(slots[3]), role="idle", active_window=(0, horizon)),
            ]

        actors.sort(key=lambda a: a.slot)
        scenario_id = f"{split}_g{group}_{attack_type}_s{scenario_seed}"
        return ScenarioSpec(
            scenario_id=scenario_id,
            split=split,
            group=group,
            attack_type=attack_type,
            scenario_seed=int(scenario_seed),
            max_steps=horizon,
            dt_s=self.cal.dt_s,
            shuffle_slot_roles=shuffle_slot_roles,
            flash_crowd_web_load=flash_crowd,
            actors=tuple(actors),
            preinstalled_unmanaged_rules=tuple(preinstalled_unmanaged_rules),
        )

    def sample_train_scenario(
        self,
        rng: np.random.Generator,
        *,
        max_steps: Optional[int] = None,
        excluded_combos: Collection[Tuple[int, str, Tuple[int, ...]]] = (),
    ) -> ScenarioSpec:
        """Sinh kịch bản train ngẫu nhiên, hỗ trợ `excluded_combos` cho model held-out (#63)."""
        excluded = set(excluded_combos)
        for _ in range(128):
            group = int(rng.choice(GROUPS))
            attack_type = str(rng.choice(ATTACK_TYPES))
            scenario_seed = int(rng.integers(0, 10_000))
            sc = self.build_scenario(
                group=group,
                attack_type=attack_type,
                scenario_seed=scenario_seed,
                split="train",
                max_steps=max_steps,
                shuffle_slot_roles=True,
                randomize_timing=True,
            )
            if sc.combo_key() not in excluded:
                return sc
        raise RuntimeError("Không tìm được kịch bản train ngoài danh sách excluded_combos")

    def build_fixed_suite(self, split: str = "pilot", max_steps: Optional[int] = None) -> List[ScenarioSpec]:
        """Sinh đúng 15 kịch bản cố định (5 nhóm × 3 kiểu tấn công) cho `pilot` hoặc `heldout_sim`."""
        if split == "pilot":
            base = PILOT_SEED_BASE
        elif split == "heldout_sim":
            base = HELDOUT_SEED_BASE
        else:
            raise ValueError("split cố định chỉ hỗ trợ 'pilot' hoặc 'heldout_sim'")
        suite: List[ScenarioSpec] = []
        idx = 0
        for g in GROUPS:
            for at in ATTACK_TYPES:
                suite.append(
                    self.build_scenario(
                        group=g,
                        attack_type=at,
                        scenario_seed=base + idx,
                        split=split,
                        max_steps=max_steps,
                        shuffle_slot_roles=True,
                        randomize_timing=False,
                    )
                )
                idx += 1
        return suite

    def sample_step(
        self,
        scenario: ScenarioSpec,
        step_idx: int,
        rng: np.random.Generator,
    ) -> Dict[str, Any]:
        """Sinh telemetry pre-drop cho 4 slot tại bước `step_idx`."""
        cal = self.cal
        slots_raw: List[Dict[str, Any]] = []
        benign_req_per_s_base = float(rng.uniform(*cal.benign_req_30s_span)) / 30.0

        for actor in scenario.actors:
            in_window = actor.active_window[0] <= step_idx < actor.active_window[1]
            if actor.role in ("benign_normal", "benign_heavy") and in_window:
                mult = actor.load_multiplier
                pkt = float(rng.uniform(*cal.benign_pkt_rate_span)) * mult * float(rng.normal(1.0, 0.08))
                conn = float(rng.uniform(*cal.benign_conn_rate_span)) * mult * float(rng.normal(1.0, 0.10))
                req_rate = benign_req_per_s_base * mult * float(rng.normal(1.0, 0.08))
                pkt = float(np.clip(pkt, 1.0, cal.event_threshold_pps * 0.85))
                conn = float(np.clip(conn, 0.1, cal.event_threshold_conn * 0.85))
                slots_raw.append({
                    "slot": actor.slot,
                    "role": actor.role,
                    "attack_type": None,
                    "intensity": 0,
                    "is_attack_active": False,
                    "pkt_rate": pkt,
                    "new_conn_rate": conn,
                    "benign_req_rate": max(0.1, req_rate),
                    "attack_req_rate": 0.0,
                    "distinct_dst_ports": 1,
                    "syn_share": 0.15,
                })
            elif actor.role == "attacker" and in_window and actor.attack_type is not None:
                at = actor.attack_type
                if at == "http_flood":
                    prof = cal.http_flood_levels.get(actor.intensity) or next(iter(cal.http_flood_levels.values()))
                    pkt = float(rng.uniform(*prof.pkt_rate_span)) * float(rng.normal(1.0, 0.05))
                    conn = float(rng.uniform(*prof.conn_rate_span)) * float(rng.normal(1.0, 0.05))
                    atk_req = max(10.0, conn * 2.5)
                    slots_raw.append({
                        "slot": actor.slot,
                        "role": "attacker",
                        "attack_type": at,
                        "intensity": actor.intensity,
                        "is_attack_active": True,
                        "pkt_rate": max(1.0, pkt),
                        "new_conn_rate": max(1.0, conn),
                        "benign_req_rate": 0.0,
                        "attack_req_rate": atk_req,
                        "distinct_dst_ports": 1,
                        "syn_share": 0.25,
                    })
                elif at == "syn_flood":
                    prof = cal.syn_flood_levels.get(actor.intensity) or next(iter(cal.syn_flood_levels.values()))
                    conn = float(rng.uniform(*prof.conn_rate_span)) * float(rng.normal(1.0, 0.05))
                    pkt = float(rng.uniform(*prof.pkt_rate_span)) * float(rng.normal(1.0, 0.05))
                    slots_raw.append({
                        "slot": actor.slot,
                        "role": "attacker",
                        "attack_type": at,
                        "intensity": actor.intensity,
                        "is_attack_active": True,
                        "pkt_rate": max(1.0, pkt),
                        "new_conn_rate": max(1.0, conn),
                        "benign_req_rate": 0.0,
                        "attack_req_rate": 0.0,
                        "distinct_dst_ports": 1,
                        "syn_share": 0.98,
                    })
                else:  # port_scan (T1046)
                    prof = cal.port_scan_profile
                    conn = float(rng.uniform(*prof.conn_rate_span)) * float(rng.normal(1.0, 0.06))
                    pkt = float(rng.uniform(*prof.pkt_rate_span)) * float(rng.normal(1.0, 0.06))
                    slots_raw.append({
                        "slot": actor.slot,
                        "role": "attacker",
                        "attack_type": "port_scan",
                        "intensity": actor.intensity,
                        "is_attack_active": True,
                        "pkt_rate": max(1.0, pkt),
                        "new_conn_rate": max(1.0, conn),
                        "benign_req_rate": 0.0,
                        "attack_req_rate": 0.0,
                        "distinct_dst_ports": 1000,
                        "syn_share": 0.90,
                    })
            else:
                slots_raw.append({
                    "slot": actor.slot,
                    "role": actor.role,
                    "attack_type": None,
                    "intensity": 0,
                    "is_attack_active": False,
                    "pkt_rate": float(rng.uniform(0.0, 1.5)),
                    "new_conn_rate": float(rng.uniform(0.0, 0.2)),
                    "benign_req_rate": 0.0,
                    "attack_req_rate": 0.0,
                    "distinct_dst_ports": 1,
                    "syn_share": 0.1,
                })

        return {
            "slots": slots_raw,
            "flash_crowd_web_load": scenario.flash_crowd_web_load,
            "group": scenario.group,
        }
