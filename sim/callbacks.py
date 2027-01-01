"""Custom Callbacks cho huấn luyện PPO trên SafeRL-Shield (đặt trong `sim/`).

Gồm:
  1. `summarize_rollout_metrics(...)`: hàm thuần Python tính chỉ số an ninh mạng mỗi rollout
     (có thể unit-test độc lập không cần SB3).
  2. `SecurityMetricsCallback`: ghi TensorBoard các chỉ số chống reward hacking / collapse:
     - `custom/effective_no_op_rate`
     - `custom/unsafe_proposal_rate`
     - `custom/availability_mean`
     - `custom/unblock_empty_rate`
     - `custom/avg_blocked_slots`
     Đồng thời xuất `diag_progress.csv`.
  3. `SyncVecNormalizeEvalCallback`: kế thừa `EvalCallback` của SB3, đồng bộ thống kê
     `VecNormalize` trước mỗi kỳ đánh giá và lưu `vec_normalize.pkl` tại đúng thời điểm
     cập nhật `best_model.zip`.
"""
from __future__ import annotations

import csv
import os
from collections import Counter
from typing import Any, Dict, Iterable, List, Mapping, Optional

DIAG_FIELDS = [
    "timesteps",
    "steps_in_rollout",
    "mean_reward",
    "noop_id_rate",
    "effective_no_op_rate",
    "unblock_empty_rate",
    "avg_blocked_slots",
    "unsafe_proposal_rate",
    "availability_mean",
    "top_action_id",
    "top_action_share",
]


def summarize_rollout_metrics(
    infos: Iterable[Mapping[str, Any]],
    rewards: Iterable[float],
    timesteps: int,
) -> Dict[str, Any]:
    """Tổng hợp các chỉ số an ninh mạng đặc thù của một rollout."""
    n = 0
    rew_sum = 0.0
    noop_id = 0
    eff_noop = 0
    unblock_empty = 0
    blocked_sum = 0.0
    unsafe = 0
    avail_sum = 0.0
    act_counts: Counter[int] = Counter()

    for info, r in zip(infos, rewards):
        n += 1
        rew_sum += float(r)
        pid = int(info.get("proposal_id", 0))
        act_counts[pid] += 1
        if pid == 0:
            noop_id += 1
        if info.get("effective_no_op"):
            eff_noop += 1
        if pid in (3, 6, 9, 12) and info.get("effective_no_op"):
            unblock_empty += 1
        rs = info.get("restrict_state") or []
        blocked_sum += sum(1 for x in rs if float(x) >= 1.0)
        if info.get("action_kind", "safe") != "safe":
            unsafe += 1
        avail_sum += float(info.get("availability", 1.0))

    denom = max(1, n)
    top_id, top_cnt = act_counts.most_common(1)[0] if act_counts else (0, 0)
    return {
        "timesteps": int(timesteps),
        "steps_in_rollout": n,
        "mean_reward": round(rew_sum / denom, 6),
        "noop_id_rate": round(noop_id / denom, 4),
        "effective_no_op_rate": round(eff_noop / denom, 4),
        "unblock_empty_rate": round(unblock_empty / denom, 4),
        "avg_blocked_slots": round(blocked_sum / denom, 4),
        "unsafe_proposal_rate": round(unsafe / denom, 4),
        "availability_mean": round(avail_sum / denom, 4),
        "top_action_id": int(top_id),
        "top_action_share": round(top_cnt / denom, 4),
    }


def make_security_metrics_callback(diag_csv_path: Optional[str] = None):
    """Khởi tạo `SecurityMetricsCallback` (lazy import SB3 để module vẫn import được khi thiếu SB3)."""
    from stable_baselines3.common.callbacks import BaseCallback

    class SecurityMetricsCallback(BaseCallback):
        def __init__(self, csv_path: Optional[str] = None):
            super().__init__()
            self.csv_path = csv_path
            self.rows: List[Dict[str, Any]] = []
            self._infos: List[Dict[str, Any]] = []
            self._rewards: List[float] = []

        def _on_step(self) -> bool:
            infos = self.locals.get("infos") or []
            rewards = self.locals.get("rewards")
            for idx, info in enumerate(infos):
                self._infos.append(info)
                self._rewards.append(float(rewards[idx]) if rewards is not None else 0.0)
            return True

        def _on_rollout_end(self) -> None:
            row = summarize_rollout_metrics(self._infos, self._rewards, self.num_timesteps)
            self.rows.append(row)
            self._infos.clear()
            self._rewards.clear()

            # Ghi vào TensorBoard
            self.logger.record("custom/effective_no_op_rate", row["effective_no_op_rate"])
            self.logger.record("custom/unsafe_proposal_rate", row["unsafe_proposal_rate"])
            self.logger.record("custom/availability_mean", row["availability_mean"])
            self.logger.record("custom/unblock_empty_rate", row["unblock_empty_rate"])
            self.logger.record("custom/avg_blocked_slots", row["avg_blocked_slots"])

        def _on_training_end(self) -> None:
            self.save_csv()

        def save_csv(self) -> None:
            if not self.csv_path:
                return
            os.makedirs(os.path.dirname(os.path.abspath(self.csv_path)), exist_ok=True)
            with open(self.csv_path, "w", encoding="utf-8", newline="\n") as f:
                w = csv.DictWriter(f, fieldnames=DIAG_FIELDS)
                w.writeheader()
                w.writerows(self.rows)

    return SecurityMetricsCallback(csv_path=diag_csv_path)


def make_sync_eval_callback(
    eval_env,
    *,
    best_model_save_path: str,
    log_path: str,
    eval_freq: int,
    n_eval_episodes: int,
    deterministic: bool = True,
    early_stopping_enabled: bool = False,
    max_no_improvement_evals: int = 5,
    min_evals: int = 3,
    verbose: int = 1,
):
    """Tạo `EvalCallback` tự đồng bộ `VecNormalize` & lưu `vec_normalize.pkl` khi cập nhật `best_model.zip`."""
    from stable_baselines3.common.callbacks import (
        BaseCallback,
        EvalCallback,
        StopTrainingOnNoModelImprovement,
    )
    from stable_baselines3.common.vec_env import VecNormalize, sync_envs_normalization

    class _SaveVecNormalizeOnBest(BaseCallback):
        def __init__(self, save_dir: str):
            super().__init__()
            self.save_dir = save_dir

        def _on_step(self) -> bool:
            if isinstance(self.training_env, VecNormalize):
                self.training_env.save(os.path.join(self.save_dir, "vec_normalize.pkl"))
            return True

    callback_after_eval = None
    if early_stopping_enabled:
        callback_after_eval = StopTrainingOnNoModelImprovement(
            max_no_improvement_evals=int(max_no_improvement_evals),
            min_evals=int(min_evals),
            verbose=verbose,
        )

    class SyncVecNormalizeEvalCallback(EvalCallback):
        def _on_step(self) -> bool:
            if self.eval_freq > 0 and self.n_calls % self.eval_freq == 0:
                if isinstance(self.training_env, VecNormalize) and isinstance(self.eval_env, VecNormalize):
                    sync_envs_normalization(self.training_env, self.eval_env)
            return super()._on_step()

    return SyncVecNormalizeEvalCallback(
        eval_env,
        callback_on_new_best=_SaveVecNormalizeOnBest(best_model_save_path),
        callback_after_eval=callback_after_eval,
        n_eval_episodes=int(n_eval_episodes),
        eval_freq=int(eval_freq),
        log_path=log_path,
        best_model_save_path=best_model_save_path,
        deterministic=bool(deterministic),
        verbose=verbose,
    )
