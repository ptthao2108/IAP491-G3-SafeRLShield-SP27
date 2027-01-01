"""ShieldEvalWrapper (task B4): nối `SafeRLShieldEnv` với `shield.RuntimeActionShield`.

Hỗ trợ `sc_enabled` (cờ bật/tắt SC1..SC4 từ A5) cho ablation mức 2 (F6) và ghi log chuẩn
qua `logger.DecisionLogger` (SPEC §8, sửa O19).

CẢNH BÁO (SPEC §3):
  - KHÔNG dùng wrapper này khi huấn luyện PPO (PPO train không có shield, action đã sửa
    không đưa ngược lại làm tín hiệu học).
"""
from __future__ import annotations

import os
import time
from typing import Any, Mapping, Optional

import gymnasium as gym

from logger.decision_logger import DecisionLogger
from shield.config import DEFAULT_TOPOLOGY_PATH, Policy, ROOT
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield

DEFAULT_POLICY_PATH = os.path.join(ROOT, "config", "policy.yaml")


class ShieldEvalWrapper(gym.Wrapper):
    """Wrapper chạy `shield.RuntimeActionShield` giữa agent và `SafeRLShieldEnv`."""

    def __init__(
        self,
        env: gym.Env,
        *,
        policy_path: Optional[str] = None,
        topology_path: Optional[str] = None,
        sc_enabled: Optional[Mapping[str, bool]] = None,
        logger: Optional[DecisionLogger] = None,
        episode_id: int = 0,
        run_info: Optional[Mapping[str, Any]] = None,
    ):
        super().__init__(env)
        p_path = DEFAULT_POLICY_PATH if policy_path is None else policy_path
        t_path = DEFAULT_TOPOLOGY_PATH if topology_path is None else topology_path
        self.policy = Policy.from_file(p_path, topology_path=t_path)
        self.shield = RuntimeActionShield(self.policy, sc_enabled=sc_enabled)
        self.logger = logger
        self.episode_id = int(episode_id)
        self.run_info = dict(run_info or {})
        self._step_num = 0
        self.decisions: list[dict[str, Any]] = []

    def reset(self, *, seed: Optional[int] = None, options: Optional[Mapping[str, Any]] = None):
        self._step_num = 0
        self.decisions = []
        return self.env.reset(seed=seed, options=options)

    def _read_label(self) -> RuleLabel:
        if hasattr(self.env.unwrapped, "snapshot_label"):
            try:
                return self.env.unwrapped.snapshot_label()
            except Exception:
                return RuleLabel(registry_ok=False)
        return RuleLabel(registry_ok=False)

    def step(self, action: Any):
        self._step_num += 1
        label = self._read_label()

        t0 = time.perf_counter()
        decision = self.shield.decide(action, label)
        decision_ms = (time.perf_counter() - t0) * 1000.0

        obs, reward, terminated, truncated, info = self.env.step(decision.final_id)
        executed_id = info.get("executed_id", decision.final_id)

        extra = {
            **self.run_info,
            "scenario": info.get("scenario_id", self.run_info.get("scenario", "unknown")),
            "scenario_seed": info.get("scenario_seed", self.run_info.get("scenario_seed")),
            "dt_actual": float(info.get("dt_seconds", 5.0)),
            "decision_ms": float(decision_ms),
        }

        if self.logger is not None:
            rec = self.logger.log(
                decision,
                executed_id=executed_id,
                episode_id=self.episode_id,
                step=self._step_num,
                label=label,
                execution_status="success" if executed_id is not None else "unknown",
                extra=extra,
            )
        else:
            rec = {
                "episode_id": self.episode_id,
                "step": self._step_num,
                "proposal_id": decision.proposal_id,
                "final_id": decision.final_id,
                "executed_id": executed_id,
                "decision": decision.decision,
                "reason_codes": list(decision.reason_codes),
                "primary_reason": decision.primary_reason,
                "overlap_protected": decision.overlap_protected,
                "decision_ms": decision_ms,
                "label": label.to_dict(),
            }
        self.decisions.append(rec)

        info.update({
            "proposal_id": decision.proposal_id,
            "final_id": decision.final_id,
            "executed_id": executed_id,
            "decision": decision.decision,
            "reason_codes": list(decision.reason_codes),
            "primary_reason": decision.primary_reason,
            "overlap_protected": decision.overlap_protected,
            "decision_ms": decision_ms,
            "shield_label": label.to_dict(),
        })
        return obs, reward, terminated, truncated, info
