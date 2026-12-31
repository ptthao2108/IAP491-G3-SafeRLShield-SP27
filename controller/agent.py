"""Vòng quyết định của controller (SPEC §3, §4.1): telemetry -> policy -> shield -> enforcement.

Chạy trong container controller (10.10.99.10) và gọi gateway qua mgmt_net; host chỉ điều phối traffic, probe và ghi file.
Một bước trả về bản ghi JSON: telemetry, lệnh policy, kết quả shield, lệnh thực thi và bản ghi quyết định cho host ghi log.
"""
from __future__ import annotations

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
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
        return IdPolicyAdapter(StaticPolicy(policy_path=policy_path), catalog_policy, name="static")
    if name == "mock_aggressive":     # policy stress cố tình đề xuất ID 13-21 để thử shield; không phải PPO, chỉ chạy qua shield
        return IdPolicyAdapter(MockAggressivePolicy(), catalog_policy, name="mock_aggressive")
    if name == "stress_sc4":     # policy stress SC4: unblock slot có rule unmanaged cài sẵn; không phải PPO, chỉ chạy qua shield
        slots = list(stress_slots) if not isinstance(stress_slots, str) else [stress_slots]
        bad = [s for s in slots if s not in STRESS_SLOTS]
        if not slots or bad:     # slot sai thì policy âm thầm ra no_op mọi bước: phải báo lỗi
            raise ValueError(f"stress_sc4 cần slot trong {list(STRESS_SLOTS)}, nhận {list(stress_slots)!r}")
        return IdPolicyAdapter(StressSC4Policy(slots=slots, policy_path=policy_path), catalog_policy, name="stress_sc4")
    if name == "ppo":     # model đã xuất ra .npz (scripts/export_ppo_npz.py), chạy bằng numpy
        # không shield thì mọi ID đi thẳng gateway; ID 21 (isolate_web) đưa web server offline, availability giảm là hành vi đúng
        return PpoPolicyAdapter(NumpyPpo.from_npz(model_path), catalog_policy, name="ppo")
    if name == "ppo_mock":
        return MockPPOPolicy(rate_limit_pps=rate_limit_pps)
    if name == "rate_limit_probe":
        return RateLimitProbePolicy(rate_limit_pps=rate_limit_pps, **({} if policy_ttl is None else {"ttl": policy_ttl}))
    raise ValueError(f"Unknown policy: {name}")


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
        catalog_policy = (ShieldPolicy.from_file(shield_policy_path)
                          if use_shield or policy_name in ("static", "ppo") + SHIELD_ONLY else None)
        self.policy = build_policy(policy_name, rate_limit_pps, policy_ttl, catalog_policy, shield_policy_path, model_path,
                                   stress_slots=stress_slots)
        self.policy.reset()
        self.observation = observation or ObservationAdapter.from_config()   # IP slot và hằng số từ config/, không viết cứng
        self.shield_policy = self.pipeline = self.enforcement = self._logger = None
        if use_shield:
            self.shield_policy = catalog_policy
            if snapshot is None and hasattr(gateway, "ruleset"):
                snapshot = lambda: {"t": time.time(), "nft": gateway.ruleset()}  # noqa: E731
            self.enforcement = GatewayEnforcement(self.shield_policy, gateway, rate_limit_pps=rate_limit_pps,
                                                  snapshot=snapshot)
            names = {i: s.name for i, s in self.shield_policy.catalog.items()}
            self._logger = _RecordingLogger(self.shield_policy.policy_version, names)
            self.pipeline = ShieldPipeline(RuntimeActionShield(self.shield_policy), self.enforcement, self._logger)

    @property
    def model_info(self) -> Optional[Dict[str, Any]]:
        # đọc trực tiếp: thiếu thuộc tính của model phải lỗi, không được thành "không có model"
        return self.policy.model_info if isinstance(self.policy, PpoPolicyAdapter) else None

    @property
    def policy_version(self) -> Optional[str]:
        return self.shield_policy.policy_version if self.shield_policy else None

    @property
    def action_names(self) -> Dict[int, str]:
        return {i: s.name for i, s in self.shield_policy.catalog.items()} if self.shield_policy else {}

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
            dec, executed_id = self.pipeline.step(proposal_to_action_id(self.shield_policy, proposal),
                                                  episode_id=None, step=step)
            step_ms = (time.perf_counter() - t0) * 1000.0
            verdict, reason = dec.decision, dec.primary_reason
            enf_ms = self.enforcement.last_gateway_ms
            enf_wall_ms = round(self.enforcement.last_apply_ms, 2)
            snapshot_ms = round(self.enforcement.last_snapshot_ms, 2)
            shield_ms = round(max(0.0, step_ms - self.enforcement.last_apply_ms - self.enforcement.last_snapshot_ms), 2)
            final_act = action_from_id(self.shield_policy, dec.final_id)
            done = action_from_id(self.shield_policy, executed_id)          # điểm tính theo cái gateway đã áp
            mitigation = done.action in MITIGATING
            decision_record = self._logger.last
        else:
            verdict, reason, shield_ms, snapshot_ms = "BYPASS", "NO_SHIELD", 0.0, 0.0
            final_act = done = proposal
            mitigation = False
            enf_ms = enf_wall_ms = 0.0
            t0 = time.perf_counter()
            if final_act.action == "rollback":
                enf_ms = float(gw.rollback().get("rollback_ms", 0.0))
                enf_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            elif final_act.action != "no_op":
                res = gw.enforce(action=final_act.action, target=final_act.target, ttl=final_act.ttl, rate=final_act.rate)
                enf_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                enf_ms = float(res.get("enforce_ms", 0.0))
                # lệnh bị enforcer bỏ qua (action no_op) không phải mitigation
                mitigation = bool(res.get("ok")) and res.get("action") != "no_op"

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

    def close(self) -> None:
        if self._logger is not None:
            self._logger.close()
