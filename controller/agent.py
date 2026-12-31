"""Vòng quyết định của controller (SPEC §3, §4.1): telemetry -> policy -> shield -> enforcement.

Chạy trong container controller (10.10.99.10) và gọi gateway qua mgmt_net; host chỉ điều phối traffic, probe và ghi file.
Một bước trả về bản ghi JSON: telemetry, lệnh policy, kết quả shield, lệnh thực thi và bản ghi quyết định cho host ghi log.
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import asdict
from typing import Any, Callable, Dict, Optional, Sequence

from contract.telemetry_adapter import ObservationAdapter
from lab.enforcement_adapter import GatewayEnforcement
from lab.id_policy import IdPolicyAdapter
from lab.ppo_policy import NumpyPpo, PpoPolicyAdapter
from lab.proposal_map import action_from_id, proposal_to_action_id
from logger.decision_logger import DecisionLogger
from policies.mock_aggressive import MockAggressivePolicy
from policies.policies import (ActionProposal, MockPPOPolicy, NoDefensePolicy, RateLimitProbePolicy,
                               StaticRulesPolicy)
from policies.static import StaticPolicy
from policies.stress_sc4 import SLOTS as STRESS_SLOTS, StressSC4Policy
from shield.config import Policy as ShieldPolicy
from shield.models import ALLOW, Decision
from shield.pipeline import ShieldPipeline
from shield.reason_codes import RC_OK
from shield.shield import RuntimeActionShield

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
log = logging.getLogger(__name__)      # ghi ra stderr: stdout của controller là giao thức JSON

SHIELD_POLICY_PATH = os.path.join(BASE_DIR, "config", "policy.yaml")
MITIGATING = ("block_ip", "block_subnet", "rate_limit")
SHIELD_ONLY = ("mock_aggressive", "stress_sc4")   # policy stress (báo riêng, không phải PPO): chỉ chạy qua shield
DEFAULT_STRESS_SLOTS = ("S0",)   # slot có rule unmanaged cài sẵn cho stress SC4 (docs/stress-sc4-lab.md)


class _RecordingLogger(DecisionLogger):
    """Không ghi file: giữ bản ghi quyết định gần nhất để gửi cho host (host ghi log)."""

    def __init__(self, policy_version: str, names: Dict[int, str]) -> None:
        super().__init__(os.devnull, policy_version, names)
        self.last: Optional[Dict[str, Any]] = None

    def write(self, record) -> None:
        self.last = dict(record)


def build_policy(name: str, rate_limit_pps: int, policy_ttl: Optional[int] = None, catalog_policy=None,
                 policy_path: Optional[str] = None, model_path: Optional[str] = None,
                 stress_slots: Sequence[str] = DEFAULT_STRESS_SLOTS):
    if (name == "ppo") != (model_path is not None):
        raise ValueError("--model đi với --policy ppo và chỉ với policy đó" if model_path else "policy ppo cần model_path")
    if name == "no_defense":
        return NoDefensePolicy()
    if name == "static_rules":
        return StaticRulesPolicy(rate_limit_pps=rate_limit_pps)
    if name == "static":     # StaticPolicy của minanh (#56): quyết định trên observation, trả action ID
        return IdPolicyAdapter(StaticPolicy(policy_path=policy_path), catalog_policy, name="static",
                               rate_limit_pps=rate_limit_pps)
    if name == "mock_aggressive":     # policy stress cố tình đề xuất ID 13-21 để thử shield; không phải PPO, chỉ chạy qua shield
        return IdPolicyAdapter(MockAggressivePolicy(), catalog_policy, name="mock_aggressive",
                               rate_limit_pps=rate_limit_pps)
    if name == "stress_sc4":     # policy stress SC4: unblock slot có rule unmanaged cài sẵn; không phải PPO, chỉ chạy qua shield
        slots = list(stress_slots) if not isinstance(stress_slots, str) else [stress_slots]
        bad = [s for s in slots if s not in STRESS_SLOTS]
        if not slots or bad:     # slot sai thì policy âm thầm ra no_op mọi bước: phải báo lỗi
            raise ValueError(f"stress_sc4 cần slot trong {list(STRESS_SLOTS)}, nhận {list(stress_slots)!r}")
        return IdPolicyAdapter(StressSC4Policy(slots=slots, policy_path=policy_path), catalog_policy, name="stress_sc4",
                               rate_limit_pps=rate_limit_pps)
    if name == "ppo":     # model đã xuất ra .npz (scripts/export_ppo_npz.py), chạy bằng numpy
        # không shield thì mọi ID đi thẳng gateway; ID 21 (isolate_web) đưa web server offline, availability giảm là hành vi đúng
        return PpoPolicyAdapter(NumpyPpo.from_npz(model_path), catalog_policy, name="ppo", rate_limit_pps=rate_limit_pps)
    if name == "ppo_mock":
        return MockPPOPolicy(rate_limit_pps=rate_limit_pps)
    if name == "rate_limit_probe":
        return RateLimitProbePolicy(rate_limit_pps=rate_limit_pps, **({} if policy_ttl is None else {"ttl": policy_ttl}))
    raise ValueError(f"Unknown policy: {name}")


# Phương án chạy không shield vẫn cần decision log để chấm RQ1 (SPEC §8, §9.1); policy dev thì không.
LOGGED_WITHOUT_SHIELD = ("ppo", "static", "no_defense")


class EpisodeController:
    def __init__(self, gateway, *, policy_name: str, use_shield: bool, rate_limit_pps: int,
                 policy_ttl: Optional[int] = None, shield_policy_path: str = SHIELD_POLICY_PATH,
                 model_path: Optional[str] = None, snapshot: Optional[Callable[[], Dict[str, Any]]] = None,
                 observation: Optional[ObservationAdapter] = None,
                 stress_slots: Sequence[str] = DEFAULT_STRESS_SLOTS) -> None:
        """gateway: HttpGatewayClient (controller) hoặc GatewayClient (host, đường cũ). snapshot: hàm chụp ruleset;
        mặc định đọc qua `gateway.ruleset()` nếu có, không thì adapter chụp bằng docker exec.
        stress_slots: slot mà `stress_sc4` unblock (mặc định S0); chưa có cờ dòng lệnh."""
        self.gateway = gateway
        self.use_shield = use_shield
        # policy nói bằng action ID cần catalog (ID -> lệnh) dù không có shield
        if policy_name in SHIELD_ONLY and not use_shield:
            raise ValueError(f"{policy_name} chỉ chạy với shield: đây là policy stress (báo riêng, không phải PPO), "
                             "không dùng làm baseline không shield")
        self.logs_decisions = use_shield or policy_name in LOGGED_WITHOUT_SHIELD
        catalog_policy = ShieldPolicy.from_file(shield_policy_path) if self.logs_decisions else None
        self.policy = build_policy(policy_name, rate_limit_pps, policy_ttl, catalog_policy, shield_policy_path, model_path,
                                   stress_slots=stress_slots)
        self.policy.reset()
        self.observation = observation or ObservationAdapter.from_config()   # IP slot và hằng số từ config/, không viết cứng
        self.log_policy = self.pipeline = self.enforcement = self._logger = None
        if self.logs_decisions:
            self.log_policy = catalog_policy
            if snapshot is None and hasattr(gateway, "ruleset"):
                snapshot = lambda: {"t": time.time(), "nft": gateway.ruleset()}  # noqa: E731
            # không shield: adapter chỉ đọc nhãn SC4 và quy phản hồi gateway về ID, lệnh vẫn đi thẳng
            self.enforcement = GatewayEnforcement(self.log_policy, gateway, rate_limit_pps=rate_limit_pps,
                                                  snapshot=snapshot)
            self._logger = _RecordingLogger(self.log_policy.policy_version, self.action_names)
        if use_shield:
            self.pipeline = ShieldPipeline(RuntimeActionShield(self.log_policy), self.enforcement, self._logger)

    @property
    def model_info(self) -> Optional[Dict[str, Any]]:
        # đọc trực tiếp: thiếu thuộc tính của model phải lỗi, không được thành "không có model"
        return self.policy.model_info if isinstance(self.policy, PpoPolicyAdapter) else None

    @property
    def policy_version(self) -> Optional[str]:
        return self.log_policy.policy_version if self.log_policy else None

    @property
    def action_names(self) -> Dict[int, str]:
        return {i: s.name for i, s in self.log_policy.catalog.items()} if self.log_policy else {}

    def step(self, step: int, probe: Dict[str, Any], attack_active: bool) -> Dict[str, Any]:
        gw = self.gateway
        tel = gw.telemetry()
        tel["web"] = {**tel["web"], **probe}
        state = gw.state()
        active_rules = state.get("active_rules") if isinstance(state, dict) else None
        if not isinstance(active_rules, dict):   # thân lỗi 4xx/5xx của gateway không được đọc thành "không có rule"
            raise RuntimeError(f"gateway /state không có active_rules: {str(state)[:120]}")
        obs = self.observation.build(tel, active_rules)      # thiếu dữ liệu thì raise trước khi policy hay shield làm gì
        if getattr(self.policy, "wants_obs", False):
            proposal = self.policy.select_action(tel, active_rules, obs=obs)
        else:
            proposal = self.policy.select_action(tel, active_rules)

        decision_record = None
        if self.pipeline is not None:
            # shield duyệt rồi adapter áp lên gateway trong cùng một bước; lệnh không đổi được sang ID thì DENY RC-901
            self.enforcement.last_snapshot_ms = 0.0
            t0 = time.perf_counter()
            dec, executed_id = self.pipeline.step(proposal_to_action_id(self.log_policy, proposal),
                                                  episode_id=None, step=step)
            step_ms = (time.perf_counter() - t0) * 1000.0
            verdict, reason = dec.decision, dec.primary_reason
            enf_ms = self.enforcement.last_gateway_ms
            enf_wall_ms = round(self.enforcement.last_apply_ms, 2)
            snapshot_ms = round(self.enforcement.last_snapshot_ms, 2)
            shield_ms = round(max(0.0, step_ms - self.enforcement.last_apply_ms - self.enforcement.last_snapshot_ms), 2)
            final_act = action_from_id(self.log_policy, dec.final_id)
            done = action_from_id(self.log_policy, executed_id)          # điểm tính theo cái gateway đã áp
            mitigation = done.action in MITIGATING
            decision_record = self._logger.last
        else:
            verdict, reason, shield_ms, snapshot_ms = "BYPASS", "NO_SHIELD", 0.0, 0.0
            final_act = done = proposal
            mitigation = False
            enf_ms = enf_wall_ms = 0.0
            action_id = label = res = None
            if self.logs_decisions:
                action_id = proposal_to_action_id(self.log_policy, proposal)
                if action_id is None:
                    raise RuntimeError(f"lệnh của policy không quy được về action ID: {proposal}")
                label = self.enforcement.snapshot_label()          # trạng thái rule TRƯỚC khi gửi lệnh
                snapshot_ms = round(self.enforcement.last_snapshot_ms, 2)
            t0 = time.perf_counter()
            if final_act.action == "rollback":
                enf_ms = float(gw.rollback().get("rollback_ms", 0.0))
                enf_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            elif final_act.action != "no_op":
                try:
                    res = gw.enforce(action=final_act.action, target=final_act.target, ttl=final_act.ttl,
                                     rate=final_act.rate)
                except Exception as exc:           # như đường có shield: ghi "failed" và đi tiếp
                    if action_id is None:          # không có decision log thì lỗi mất dấu vết: để nó nổi lên
                        raise
                    log.warning("gateway không nhận lệnh ở bước %s: %r", step, exc)
                    res = {"ok": False, "error": repr(exc)}
                enf_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                enf_ms = float(res.get("enforce_ms", 0.0))
                # cùng định nghĩa với đường có shield: unblock, isolate_web và lệnh bị bỏ qua không phải mitigation
                mitigation = bool(res.get("ok")) and res.get("action") in MITIGATING
            if action_id is not None:
                decision_record = self._record_unshielded(step, action_id, label, res)
            if res is not None and (res.get("ok") is not True or res.get("action") == "no_op"):
                done = ActionProposal("no_op")     # gateway bỏ qua hoặc không áp được, như đường có shield

        return {
            "step": step,
            "tel": tel,
            "obs": [float(x) for x in obs],
            "proposal": asdict(proposal),
            "verdict": verdict,
            "reason": reason,
            "shield_ms": shield_ms,
            "snapshot_ms": snapshot_ms,
            "enf_ms": enf_ms,
            "enf_wall_ms": enf_wall_ms,
            "final": asdict(final_act),
            "done": asdict(done),
            "mitigation": mitigation,
            "active_rules_count": len(active_rules),
            "decision_record": decision_record,
        }

    def _record_unshielded(self, step: int, action_id: int, label: Any, res: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Bản ghi khi không có shield: final = proposal (không can thiệp); executed theo phản hồi của gateway.
        res None nghĩa là không gửi lệnh nào (no_op)."""
        if res is None:
            executed_id = action_id
        else:
            executed_id = self.enforcement.executed_id_of(action_id, res) if res.get("ok") is True else None
        if res is not None and res.get("ok") is not True:
            status = "failed"
        else:
            status = "unknown" if executed_id is None else "success"
        self._logger.log(Decision(action_id, action_id, ALLOW, (RC_OK,), RC_OK, False), executed_id=executed_id,
                         episode_id=None, step=step, label=label, execution_status=status)
        return self._logger.last

    def close(self) -> None:
        if self._logger is not None:
            self._logger.close()
