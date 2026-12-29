"""Decision Logger: ghi mỗi quyết định của shield thành một dòng JSON (JSON Lines).

Trường ghi log (khớp đặc tả v2):
  timestamp, episode_id, step,
  proposal_id, final_id, executed_id,            <- ba bản ghi của mỗi bước
  proposal_name, final_name,                     <- tên dễ đọc (nếu có)
  decision, reason_codes, primary_reason, policy_version, overlap_protected,
  label                                          <- ảnh chụp registry rule, để checker độc lập tái hiện SC4
  scenario, method, model_id, train_seed, scenario_seed, commit, dt_actual, decision_ms
                                                 <- nhóm "Tái lập" (SPEC §8); chỉ ghi khi có `run_info`
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from typing import Any, Dict, List, Mapping, Optional

from shield.models import Decision, RuleLabel


class DecisionLogger:
    def __init__(self, path: str, policy_version: str, names: Optional[Mapping[int, str]] = None,
                 run_info: Optional[Mapping[str, Any]] = None):
        self.path = path
        self.policy_version = policy_version
        self.names = dict(names or {})
        self.run_info = dict(run_info or {})     # trường cố định cả lượt chạy; bản ghi nào đã có giá trị riêng thì giữ nguyên
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._f = open(path, "a", encoding="utf-8")

    def log(
        self,
        decision: Decision,
        *,
        executed_id: Optional[int] = None,
        episode_id: Optional[int] = None,
        step: Optional[int] = None,
        label: Optional[RuleLabel] = None,
        execution_status: Optional[str] = None,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"),
            "episode_id": episode_id,
            "step": step,
            "proposal_id": decision.proposal_id,
            "final_id": decision.final_id,
            "executed_id": executed_id,
            "execution_status": execution_status,        # success | failed | unknown (xem log_schema)
            "proposal_name": self.names.get(decision.proposal_id) if isinstance(decision.proposal_id, int) else None,
            "final_name": self.names.get(decision.final_id),
            "decision": decision.decision,
            "reason_codes": list(decision.reason_codes),
            "primary_reason": decision.primary_reason,
            "overlap_protected": decision.overlap_protected,
            "policy_version": self.policy_version,
            "label": (label or RuleLabel()).to_dict(),
        }
        if extra:
            record.update(extra)
        self.write(record)
        return record

    def write(self, record: Mapping[str, Any]) -> None:
        """Ghi một bản ghi đã dựng sẵn (host ghi bản ghi do controller gửi qua kênh)."""
        own = {k: v for k, v in record.items() if v is not None or self.run_info.get(k) is None}   # null không xóa giá trị cả lượt chạy
        self._f.write(json.dumps({**self.run_info, **own}, ensure_ascii=False, default=str) + "\n")
        self._f.flush()

    def close(self) -> None:
        if not self._f.closed:
            self._f.close()

    def __enter__(self) -> "DecisionLogger":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def read_log(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
