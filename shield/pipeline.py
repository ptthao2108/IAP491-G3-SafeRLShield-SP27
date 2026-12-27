"""Ghép shield + enforcement + logger thành một bước xử lý hoàn chỉnh.

    proposal_id --shield--> final_id --enforcement--> executed_id --logger--> dòng JSON
"""
from __future__ import annotations

import logging
from typing import Any, Optional, Tuple

from logger.decision_logger import DecisionLogger
from .models import Decision, RuleLabel
from .shield import RuntimeActionShield

log = logging.getLogger(__name__)


class ShieldPipeline:
    def __init__(self, shield: RuntimeActionShield, enforcement, logger: Optional[DecisionLogger] = None):
        self.shield = shield
        self.enforcement = enforcement
        self.logger = logger

    def step(
        self,
        proposal_id: Any,
        label: Optional[RuleLabel] = None,
        *,
        episode_id: Optional[int] = None,
        step: Optional[int] = None,
    ) -> Tuple[Decision, int]:
        if label is None and hasattr(self.enforcement, "snapshot_label"):
            try:
                label = self.enforcement.snapshot_label()      # ảnh chụp rule thật từ enforcement
            except Exception as exc:                           # không đọc được registry: shield DENY (RC-402)
                log.warning("snapshot_label lỗi, coi registry không đọc được: %r", exc)
                label = RuleLabel(registry_ok=False)
        decision = self.shield.decide(proposal_id, label)
        try:
            executed_id = self.enforcement.apply(decision.final_id)
        except Exception:                 # enforcement lỗi: không biết action nào đã được áp dụng
            executed_id, status = None, "failed"
        else:
            status = "unknown" if executed_id is None else "success"
        if self.logger is not None:
            self.logger.log(decision, executed_id=executed_id, episode_id=episode_id, step=step,
                            label=label, execution_status=status)
        return decision, executed_id
