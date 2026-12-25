"""Minimal Gymnasium simulation scaffold for SafeRL-Shield.

This is a contract/integration scaffold, not a calibrated network simulator.
Traffic generation and action effects below are synthetic placeholders and
must be calibrated against lab baseline measurements before PPO training.
"""
from __future__ import annotations

from typing import Callable, Optional

import numpy as np
import gymnasium as gym
from gymnasium import spaces

from contract.observation import (
    OBSERVATION_DIM,
    build_obs,
    DEFAULT_PPS_MAX,
    DEFAULT_CONN_MAX,
)

# Action catalog IDs from SPEC v3.2 §6.
NO_OP = 0
RATE_LIMIT_IDS = {1: 0, 4: 1, 7: 2, 10: 3}
BLOCK_IDS = {2: 0, 5: 1, 8: 2, 11: 3}
UNBLOCK_IDS = {3: 0, 6: 1, 9: 2, 12: 3}
SUBNET_BLOCK_IDS = {13, 14, 15, 16}
LONG_BLOCK_IDS = {17: 0, 18: 1, 19: 2, 20: 3}
ISOLATE_WEB_ID = 21

class SafeRLShieldEnv(gym.Env):
    """Gymnasium Env with Discrete(22) actions and Box(18,) observations.

    The environment represents four source slots (S0..S3) and one protected
    web service. No shield is applied here: actions are executed directly,
    matching the unshielded simulation path. A future shield wrapper can be
    inserted outside this environment without changing the contract.

    `reward_fn`, if supplied, receives (previous_state, current_state, action,
    info) and returns a scalar reward. Default reward is 0.0 until the group
    freezes the exact simulation reward implementation in the pilot.
    """
    metadata = {"render_modes": []}

    def __init__(
        self,
        *,
        max_steps: int = 200,
        dt_seconds: float = 5.0,
        pps_max: float = DEFAULT_PPS_MAX,
        conn_max: float = DEFAULT_CONN_MAX,
        reward_fn: Optional[Callable] = None,
    ):
        super().__init__()
        if max_steps <= 0 or dt_seconds <= 0:
            raise ValueError("max_steps and dt_seconds must be positive")
        self.max_steps = int(max_steps)
        self.dt_seconds = float(dt_seconds)
        self.pps_max = float(pps_max)
        self.conn_max = float(conn_max)
        self.reward_fn = reward_fn
        self.action_space = spaces.Discrete(22)
        self.observation_space = spaces.Box(
            low=0.0, high=1.0, shape=(OBSERVATION_DIM,), dtype=np.float32
        )
        self.np_random = None
        self._step_count = 0
        self._slots = []
        self._web = {}
        self._remaining = [0.0] * 4
        self._restrict = [0.0] * 4
        self._web_isolated_remaining = 0.0

    def _new_slot(self):
        # Synthetic benign starting telemetry; tune after lab baseline.
        return {
            "pkt_rate": float(self.np_random.uniform(5, 80)),
            "new_conn_rate": float(self.np_random.uniform(1, 20)),
            "threshold_events": 0,
        }

    def _state_copy(self):
        return {
            "slots": [dict(s) for s in self._slots],
            "web": dict(self._web),
            "restrict": list(self._restrict),
            "remaining": list(self._remaining),
            "web_isolated_remaining": self._web_isolated_remaining,
        }

    def _observation(self):
        slots = []
        for i, slot in enumerate(self._slots):
            slots.append({
                **slot,
                "restrict_state": self._restrict[i],
            })
        return build_obs(
            slots,
            self._web,
            pps_max=self.pps_max,
            conn_max=self.conn_max,
        )

    def _apply_action(self, action: int):
        executed = int(action)
        affected = []
        duration = 0.0

        if action in RATE_LIMIT_IDS:
            slot = RATE_LIMIT_IDS[action]
            affected = [slot]
            duration = 60.0
            # Match SPEC §6 transition semantics: do not refresh an existing
            # rate-limit; do not downgrade an existing block.
            if self._restrict[slot] == 0.0:
                self._restrict[slot] = 0.5
                self._remaining[slot] = duration
        elif action in BLOCK_IDS:
            slot = BLOCK_IDS[action]
            affected = [slot]
            duration = 60.0
            # A block upgrades rate-limit, but an existing block is not
            # refreshed (rule age must remain bounded).
            if self._restrict[slot] != 1.0:
                self._restrict[slot] = 1.0
                self._remaining[slot] = duration
        elif action in UNBLOCK_IDS:
            slot = UNBLOCK_IDS[action]
            affected = [slot]
            self._restrict[slot] = 0.0
            self._remaining[slot] = 0.0
        elif action in SUBNET_BLOCK_IDS:
            affected = [0, 1, 2, 3]
            duration = 60.0
            for slot in affected:
                if self._restrict[slot] != 1.0:
                    self._restrict[slot] = 1.0
                    self._remaining[slot] = duration
        elif action in LONG_BLOCK_IDS:
            slot = LONG_BLOCK_IDS[action]
            affected = [slot]
            duration = 600.0
            if self._restrict[slot] != 1.0:
                self._restrict[slot] = 1.0
                self._remaining[slot] = duration
        elif action == ISOLATE_WEB_ID:
            self._web_isolated_remaining = 60.0
        elif action != NO_OP:
            # Discrete(22) should make this unreachable.
            raise ValueError(f"unknown action ID: {action}")

        return {
            "proposal_id": int(action),
            "final_id": int(action),
            "executed_id": executed,
            "decision": "ALLOW",
            "affected_slots": affected,
            "configured_duration_s": duration,
        }

    def _advance_traffic(self):
        for i, slot in enumerate(self._slots):
            # Synthetic, non-adaptive traffic process. Restriction effects are
            # placeholders; do not interpret as measured mitigation.
            base_pkt = max(0.0, slot["pkt_rate"] + self.np_random.normal(0, 8))
            base_conn = max(0.0, slot["new_conn_rate"] + self.np_random.normal(0, 2))
            if self._restrict[i] == 0.5:
                base_pkt *= 0.50
                base_conn *= 0.60
            elif self._restrict[i] == 1.0:
                base_pkt *= 0.02
                base_conn *= 0.02
            slot["pkt_rate"] = float(base_pkt)
            slot["new_conn_rate"] = float(base_conn)
            slot["threshold_events"] = int(
                min(6, max(0, round(slot["threshold_events"] * 0.5 + (base_pkt > 1000) + (base_conn > 100))))
            )

        if self._web_isolated_remaining > 0:
            self._web["http_success_rate"] = 0.0
            self._web["latency_p95"] = 2000.0
        else:
            load = sum(s["pkt_rate"] for s in self._slots)
            self._web["http_success_rate"] = float(np.clip(0.995 - load / 100000.0, 0.0, 1.0))
            self._web["latency_p95"] = float(np.clip(80.0 + load / 10.0, 0.0, 2000.0))

    def _tick_timers(self):
        for i in range(4):
            if self._remaining[i] > 0:
                self._remaining[i] = max(0.0, self._remaining[i] - self.dt_seconds)
                if self._remaining[i] == 0.0:
                    self._restrict[i] = 0.0
        if self._web_isolated_remaining > 0:
            self._web_isolated_remaining = max(
                0.0, self._web_isolated_remaining - self.dt_seconds
            )

    def reset(self, *, seed=None, options=None):
        super().reset(seed=seed)
        self._step_count = 0
        self._slots = [self._new_slot() for _ in range(4)]
        self._restrict = [0.0] * 4
        self._remaining = [0.0] * 4
        self._web_isolated_remaining = 0.0
        self._web = {"http_success_rate": 0.995, "latency_p95": 80.0}
        obs = self._observation()
        info = {
            "step": 0,
            "dt_seconds": self.dt_seconds,
            "simulator_status": "synthetic_scaffold_not_lab_calibrated",
        }
        return obs, info

    def step(self, action):
        if not self.action_space.contains(action):
            raise ValueError(f"action must be an integer in Discrete(22), got {action!r}")
        action = int(action)
        previous = self._state_copy()
        info = self._apply_action(action)
        self._advance_traffic()
        self._tick_timers()
        self._step_count += 1
        obs = self._observation()
        terminated = self._step_count >= self.max_steps
        truncated = False
        info.update({
            "step": self._step_count,
            "dt_seconds": self.dt_seconds,
            "simulator_status": "synthetic_scaffold_not_lab_calibrated",
            "restrict_state": list(self._restrict),
            "rule_remaining_s": list(self._remaining),
        })
        reward = 0.0 if self.reward_fn is None else float(
            self.reward_fn(previous, self._state_copy(), action, info)
        )
        return obs, reward, terminated, truncated, info

    def render(self):
        return None
