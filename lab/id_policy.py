"""Policy nói bằng action ID (`policies/static.py`, observation chuẩn hóa theo slot) nối vào runner nói bằng lệnh gateway.

Adapter đọc observation 18 chiều của bước đang chạy (cùng vector PPO nhìn), hỏi policy ra một action ID của catalog,
rồi đổi sang `ActionProposal` để đi chung đường với policy khác: có shield thì `proposal_to_action_id` đổi ngược về đúng ID
đó, không shield thì gửi thẳng gateway. ID ngoài catalog là lỗi, không đoán.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, Optional, Sequence

from contract.observation import OBSERVATION_DIM, SLOT_COUNT
from lab.proposal_map import action_from_id
from policies.policies import ActionProposal, BasePolicy

SLOT_NAMES = tuple(f"S{i}" for i in range(SLOT_COUNT))
_FIELDS = 4          # mỗi slot: pkt_rate, new_conn_rate, threshold_events, restrict_state


def obs_to_slots(obs: Sequence[float]) -> Dict[str, Dict[str, float]]:
    """Vector observation (18,) -> {"S0": {"pkt_rate", "new_conn_rate", "restrict_state"}, ...} theo `contract/observation.py`."""
    if obs is None or isinstance(obs, (str, bytes)):
        raise ValueError(f"obs phải là dãy {OBSERVATION_DIM} số, nhận {type(obs).__name__}")
    try:
        values = [float(x) for x in obs]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"obs phải là dãy {OBSERVATION_DIM} số: {exc}") from exc
    if len(values) != OBSERVATION_DIM:
        raise ValueError(f"obs phải có {OBSERVATION_DIM} chiều, nhận {len(values)}")
    return {name: {"pkt_rate": values[i * _FIELDS], "new_conn_rate": values[i * _FIELDS + 1],
                   "restrict_state": values[i * _FIELDS + 3]} for i, name in enumerate(SLOT_NAMES)}


class IdPolicyAdapter(BasePolicy):
    """`inner.act(obs_theo_slot) -> int`; `catalog_policy` là `shield.config.Policy` (catalog và IP từng slot)."""

    wants_obs = True       # EpisodeController đưa observation của bước vào select_action

    def __init__(self, inner: Any, catalog_policy: Any, name: str, rate_limit_pps: Optional[int] = None) -> None:
        self.inner = inner
        self.rate_limit_pps = rate_limit_pps     # catalog không mang mức rate: lấy mức chung của episode (SPEC §6)
        self.catalog_policy = catalog_policy
        self.name = name

    def reset(self) -> None:
        self.inner.reset()

    def _inner_input(self, obs: Any) -> Any:
        return obs_to_slots(obs)

    def select_action(self, telemetry: Dict[str, Any], active_rules: Dict[str, Any], obs: Any = None) -> ActionProposal:
        if obs is None:
            raise ValueError(f"policy {self.name} cần obs của bước, không nhận được")
        action_id = self.inner.act(self._inner_input(obs))
        if isinstance(action_id, bool) or not isinstance(action_id, int) or action_id not in self.catalog_policy.catalog:
            raise ValueError(f"policy {self.name} trả action ID {action_id!r} không có trong catalog")
        command = replace(action_from_id(self.catalog_policy, action_id), reason=f"{self.name}_id={action_id}")
        return command if self.rate_limit_pps is None else replace(command, rate=self.rate_limit_pps)
