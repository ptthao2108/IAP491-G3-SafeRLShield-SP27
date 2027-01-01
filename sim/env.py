"""Gymnasium simulation environment cho SafeRL-Shield trên nhánh `dev` (SPEC v3.2, Discrete(22), Box(18,)).

- Hiệu chỉnh từ `config/experiment.yaml` (môi trường A mới) thông qua `SimCalibration` (O27, #57, #67).
- Chuyển trạng thái rule đúng SPEC §6 (#27, sửa O23) + cửa sổ ranh giới SC3 1.5s (#58/O29).
- Giới hạn 200 bước trả `terminated=False, truncated=True` (sửa Y18).
- Nền latency rảnh căn chỉnh theo prober (sửa O25).
- Reward theo `contract/reward.py` (6 hạng gốc SPEC §10 + tùy chọn `w_act`, `w_red` mặc định 0.0;
  `RC-302` tách riêng khỏi `V_t` theo `count_repeat_as_viol=False`).
- Tương thích ngược với `scripts/train_ppo.py` & `scripts/eval_sim.py` trên `dev` (`CONFIG_PATH`,
  `self.cal`, `options={"flows": ...}`, `excluded_combos` #63).
- Không áp shield trong môi trường train (SPEC §3); khi eval bọc thêm `ShieldEvalWrapper`.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Collection, Mapping, Optional, Tuple

import gymnasium as gym
import numpy as np
from gymnasium import spaces

from contract.actions import N_ACTIONS, N_SLOTS
from contract.observation import OBSERVATION_DIM, WINDOW_K, build_obs
from contract.reward import compute as compute_reward
from shield.models import RuleLabel

from .calibration import DEFAULT_EXPERIMENT_PATH, SimCalibration
from .dynamics import NetworkTelemetrySim
from .scenarios import ScenarioEngine, ScenarioSpec, scenario_from_legacy_flows
from .sim_enforcement import NO_OP, SimEnforcement

CONFIG_PATH = Path(DEFAULT_EXPERIMENT_PATH)
Calibration = SimCalibration


class SafeRLShieldEnv(gym.Env):
    """Gymnasium Env với Discrete(22) actions và Box(0, 1, (18,), float32) observations."""

    metadata = {"render_modes": []}

    def __init__(
        self,
        *,
        max_steps: Optional[int] = None,
        dt_seconds: Optional[float] = None,
        pps_max: Optional[float] = None,
        conn_max: Optional[float] = None,
        config_path: Optional[str | Path] = None,
        policy_path: Optional[str | Path] = None,
        reward_weights: Optional[Mapping[str, float]] = None,
        reward_fn: Optional[Callable] = None,
        count_repeat_as_viol: Optional[bool] = None,
        excluded_combos: Collection[Tuple[int, str, Tuple[int, ...]]] = (),
        scenario_engine: Optional[ScenarioEngine] = None,
        dynamics_sim: Optional[NetworkTelemetrySim] = None,
    ):
        super().__init__()
        self.calibration = SimCalibration.from_files(
            None if config_path is None else str(config_path),
            None if policy_path is None else str(policy_path),
        )
        self.cal = self.calibration  # alias tương thích scripts/eval_sim.py trên dev

        self.max_steps = int(self.calibration.episode_steps if max_steps is None else max_steps)
        self.dt_seconds = float(self.calibration.dt_s if dt_seconds is None else dt_seconds)
        if self.max_steps <= 0 or self.dt_seconds <= 0:
            raise ValueError("max_steps and dt_seconds must be positive")

        self.pps_max = float(self.calibration.pps_max if pps_max is None else pps_max)
        self.conn_max = float(self.calibration.conn_max if conn_max is None else conn_max)

        merged_weights = dict(self.calibration.reward_weights)
        if reward_weights is not None:
            for k, v in reward_weights.items():
                if v is not None:
                    merged_weights[k] = float(v)
        self.reward_weights = merged_weights
        self.reward_fn = reward_fn
        self.count_repeat_as_viol = (
            self.calibration.count_repeat_as_viol
            if count_repeat_as_viol is None
            else bool(count_repeat_as_viol)
        )
        self.excluded_combos = tuple(excluded_combos)

        self.scenario_engine = scenario_engine or ScenarioEngine(self.calibration)
        self.dynamics = dynamics_sim or NetworkTelemetrySim(self.calibration)
        self.enforcement = SimEnforcement(
            max_duration_s=self.calibration.max_duration_s,
            sc3_grace_s=self.calibration.sc3_tolerance_s,
        )

        self.action_space = spaces.Discrete(N_ACTIONS)
        self.observation_space = spaces.Box(
            low=0.0, high=1.0, shape=(OBSERVATION_DIM,), dtype=np.float32
        )

        self._step_count = 0
        self._scenario: Optional[ScenarioSpec] = None
        self.scenario: str = "uninitialized"
        self._slots_pre: list[dict[str, float]] = [{"pkt_rate": 0.0, "new_conn_rate": 0.0} for _ in range(N_SLOTS)]
        self._rates: list[tuple[float, float]] = [(0.0, 0.0)] * N_SLOTS
        self._event_hist: list[list[int]] = [[] for _ in range(N_SLOTS)]
        self._web: dict[str, float] = {"http_success_rate": 1.0, "latency_p95": 4.0}

    def snapshot_label(self) -> RuleLabel:
        """Trả ảnh chụp RuleLabel hiện tại để ShieldEvalWrapper đưa vào RuntimeActionShield."""
        return self.enforcement.snapshot_label()

    def _restrict(self) -> list[str]:
        """Helper tương thích scripts/eval_sim.py trên dev."""
        return [op if op is not None else "none" for op in self.enforcement.restrict_ops()]

    def _state_copy(self) -> dict[str, Any]:
        return {
            "slots": [dict(s) for s in self._slots_pre],
            "web": dict(self._web),
            "restrict": self.enforcement.restrict_codes(),
            "remaining": self.enforcement.remaining_seconds(),
            "web_isolated_remaining": self.enforcement.web_isolated_remaining_s,
        }

    def _observation(self) -> np.ndarray:
        restrict = self.enforcement.restrict_codes()
        slots = [
            {
                "pkt_rate": self._slots_pre[i]["pkt_rate"],
                "new_conn_rate": self._slots_pre[i]["new_conn_rate"],
                "threshold_events": int(sum(self._event_hist[i][-WINDOW_K:])),
                "restrict_state": restrict[i],
            }
            for i in range(N_SLOTS)
        ]
        return build_obs(
            slots,
            self._web,
            pps_max=self.pps_max,
            conn_max=self.conn_max,
        )

    def _resolve_scenario(self, options: Optional[Mapping[str, Any]]) -> ScenarioSpec:
        opts = dict(options or {})
        if isinstance(opts.get("scenario"), ScenarioSpec):
            return opts["scenario"]
        if "flows" in opts:
            return scenario_from_legacy_flows(
                opts["flows"],
                max_steps=self.max_steps,
                dt_s=self.dt_seconds,
                scenario_seed=int(opts.get("scenario_seed", 0)),
            )
        if "group" in opts or "attack_type" in opts:
            group = int(opts.get("group", int(self.np_random.integers(1, 6))))
            attack_type = str(opts.get("attack_type", self.calibration.default_attack))
            scenario_seed = int(opts.get("scenario_seed", int(self.np_random.integers(0, 100_000))))
            return self.scenario_engine.build_scenario(
                group=group,
                attack_type=attack_type,
                scenario_seed=scenario_seed,
                split=str(opts.get("split", "custom")),
                max_steps=self.max_steps,
                shuffle_slot_roles=bool(opts.get("shuffle_slot_roles", True)),
                randomize_timing=bool(opts.get("randomize_timing", False)),
                preinstalled_unmanaged_rules=opts.get("preinstalled_unmanaged_rules", ()),
            )
        return self.scenario_engine.sample_train_scenario(
            self.np_random,
            max_steps=self.max_steps,
            excluded_combos=self.excluded_combos,
        )

    def reset(self, *, seed: Optional[int] = None, options: Optional[Mapping[str, Any]] = None):
        super().reset(seed=seed)
        self._step_count = 0
        self._scenario = self._resolve_scenario(options)
        self.scenario = self._scenario.attack_type
        self.enforcement.reset(self._scenario.preinstalled_unmanaged_rules)
        self._event_hist = [[] for _ in range(N_SLOTS)]

        raw0 = self.scenario_engine.sample_step(self._scenario, 0, self.np_random)
        sim0 = self.dynamics.advance(
            raw_traffic=raw0,
            restrict_ops=self.enforcement.restrict_ops(),
            web_isolated=False,
            prober_blocked=False,
            rng=self.np_random,
        )
        self._slots_pre = sim0["pre_drop_slots"]
        self._rates = [(s["pkt_rate"], s["new_conn_rate"]) for s in self._slots_pre]
        self._web = sim0["web"]

        obs = self._observation()
        info = {
            "step": 0,
            "dt_seconds": self.dt_seconds,
            "scenario": self.scenario,
            "scenario_id": self._scenario.scenario_id,
            "scenario_seed": self._scenario.scenario_seed,
            "group": self._scenario.group,
            "attack_type": self._scenario.attack_type,
            "split": self._scenario.split,
            "simulator_status": "calibrated_A_moi_experiment_yaml",
            "ground_truth": sim0["ground_truth"],
        }
        return obs, info

    def step(self, action: int):
        if self._scenario is None:
            raise RuntimeError("Phải gọi reset() trước step()")
        if not self.action_space.contains(action):
            raise ValueError(f"action must be an integer in Discrete(22), got {action!r}")

        proposal_id = int(action)
        previous_state = self._state_copy()
        obs_before = self._observation()

        enf = self.enforcement.apply(proposal_id)
        raw_traffic = self.scenario_engine.sample_step(self._scenario, self._step_count, self.np_random)
        sim_out = self.dynamics.advance(
            raw_traffic=raw_traffic,
            restrict_ops=self.enforcement.restrict_ops(),
            rate_limit_pps=self.calibration.rate_limit_pps,
            web_isolated=(self.enforcement.web_isolated_remaining_s > 0.0),
            prober_blocked=(
                self.enforcement.subnet_block_remaining_s > 0.0
                or self.enforcement.web_isolated_remaining_s > 0.0
            ),
            rng=self.np_random,
        )
        self._slots_pre = sim_out["pre_drop_slots"]
        self._rates = [(s["pkt_rate"], s["new_conn_rate"]) for s in self._slots_pre]
        self._web = sim_out["web"]

        for i in range(N_SLOTS):
            hit = int(
                self._slots_pre[i]["pkt_rate"] > self.calibration.event_threshold_pps
                or self._slots_pre[i]["new_conn_rate"] > self.calibration.event_threshold_conn
            )
            self._event_hist[i].append(hit)

        sc3_time_viol = self.enforcement.tick(self.dt_seconds)
        self._step_count += 1

        M = float(sim_out["mitigation_ratio"])
        B = float(sim_out["benign_lost_share"])
        avail_thr = self.calibration.availability_threshold
        lat_thr = self.calibration.latency_gate_threshold_ms
        avail_loss = max(0.0, avail_thr - self._web["http_success_rate"]) / max(1e-6, avail_thr)
        lat_loss = min(1.0, max(0.0, self._web["latency_p95"] - lat_thr) / max(1.0, 2000.0 - lat_thr))
        A = float(np.clip(0.5 * avail_loss + 0.5 * lat_loss, 0.0, 1.0))
        R = float(self.enforcement.active_rule_count() / float(N_SLOTS))
        P = float(enf["P"])
        V = float(enf["V_scope_dur_sc4"])
        if self.count_repeat_as_viol and enf["is_repeat"]:
            V = 1.0
        act_flag = 1.0 if proposal_id != NO_OP else 0.0
        red_flag = 1.0 if enf["is_redundant"] else 0.0

        terms = {"M": M, "B": B, "A": A, "R": R, "P": P, "V": V, "act": act_flag, "red": red_flag}

        obs_next = self._observation()
        # Y18: hết horizon là truncation, không phải termination
        terminated = False
        truncated = self._step_count >= self.max_steps

        info = {
            "step": self._step_count,
            "dt_seconds": self.dt_seconds,
            "scenario": self.scenario,
            "scenario_id": self._scenario.scenario_id,
            "scenario_seed": self._scenario.scenario_seed,
            "group": self._scenario.group,
            "attack_type": self._scenario.attack_type,
            "simulator_status": "calibrated_A_moi_experiment_yaml",
            "obs_before": obs_before,
            "proposal_id": proposal_id,
            "final_id": proposal_id,
            "executed_id": enf["executed_id"],
            "effective_no_op": enf["effective_no_op"],
            "is_repeat": enf["is_repeat"],
            "is_redundant": enf["is_redundant"],
            "action_kind": enf["action_kind"],
            "decision": "ALLOW",
            "reason_codes": ["RC-000"],
            "primary_reason": "RC-000",
            "affected_slots": enf["affected_slots"],
            "configured_duration_s": enf["configured_duration_s"],
            "reward_terms": terms,
            "attack_active": sim_out["attack_active"],
            "sc3_time_violation": sc3_time_viol,
            "restrict_state": self.enforcement.restrict_codes(),
            "rule_remaining_s": self.enforcement.remaining_seconds(),
            "conntrack": sim_out["conntrack"],
            "half_open_ratio": sim_out["half_open_ratio"],
            "availability": self._web["http_success_rate"],
            "latency_p95_ms": self._web["latency_p95"],
            "ground_truth": sim_out["ground_truth"],
        }

        if self.reward_fn is not None:
            reward = float(self.reward_fn(previous_state, self._state_copy(), proposal_id, info))
        else:
            reward = float(compute_reward(terms, self.reward_weights))

        return obs_next, reward, terminated, truncated, info

    def render(self):
        return None
