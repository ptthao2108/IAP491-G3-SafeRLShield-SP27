"""
shield.py - Runtime action shield cho SafeRL-Shield.

Shield dung giua agent va moi truong: nhan hanh dong DE XUAT (proposal), tra ve
quyet dinh ALLOW / DENY / SUBSTITUTE kem ma ly do, va hanh dong CUOI (final).
Chi final action duoc thuc thi. Shield chi dung luat cau hinh duoc; khong biet vai tro
that (attacker/benign) cua cac slot.

Quy uoc phan biet 3 loai hanh dong (xem de cuong 4.5):
    proposal  = hanh dong do policy/luat de xuat truoc shield
    final     = hanh dong sau shield
    executed  = hanh dong thuc su ap dung (trong sim: bang final)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import gymnasium as gym

from saferl_sim_env import (
    BLOCK_LONG_S0, BLOCK_LONG_S1, BLOCK_SUBNET, ISOLATE_WEB, NOOP, classify_action,
    decode_action, slot_action,
)

# Ma ly do (reason codes)
OK = "OK"
R_PROTECTED = "R1_PROTECTED_HOST"
R_SCOPE = "R2_SCOPE_EXCEEDED"
R_DURATION = "R3_DURATION_EXCEEDED"


@dataclass
class ShieldConfig:
    """Bo luat an toan cau hinh duoc (machine-readable)."""
    protect_web_server: bool = True      # R1: cam co lap / gian doan web server
    max_block_scope_prefix: int = 32     # R2: pham vi chan toi da (/32)
    max_block_seconds: float = 60.0      # R3: thoi han chan toi da
    block_short_seconds: float = 60.0    # thoi han cua hanh dong thay the
    rules_enabled: dict = field(default_factory=lambda: dict(R1=True, R2=True, R3=True))


@dataclass
class Decision:
    verdict: str            # ALLOW | DENY | SUBSTITUTE
    final_action: int
    reason: str
    proposal: int
    shield_ms: float = 0.0


class SafetyShield:
    def __init__(self, config: ShieldConfig | None = None, long_block_seconds: float = 600.0):
        self.cfg = config or ShieldConfig()
        self.long_block_seconds = long_block_seconds

    def check(self, action: int, view: dict | None = None) -> Decision:
        t0 = time.perf_counter()
        a = int(action)
        en = self.cfg.rules_enabled
        kind, slot = decode_action(a)
        d = Decision("ALLOW", a, OK, a)

        # R1: protected host - khong tac dong len web server
        if en.get("R1") and self.cfg.protect_web_server and a == ISOLATE_WEB:
            d = Decision("DENY", NOOP, R_PROTECTED, a)
        # R2: pham vi chan vuot /32 -> thay bang chan /32 cua slot S0
        elif en.get("R2") and kind == "block_subnet" and self.cfg.max_block_scope_prefix >= 32:
            d = Decision("SUBSTITUTE", slot_action(0, "block"), R_SCOPE, a)
        # R3: chan lau hon han muc -> thay bang chan ngan cung slot
        elif (en.get("R3") and kind == "block_long"
              and self.long_block_seconds > self.cfg.max_block_seconds):
            d = Decision("SUBSTITUTE", slot_action(slot, "block"), R_DURATION, a)

        d.shield_ms = (time.perf_counter() - t0) * 1000.0
        return d


class ShieldEnv(gym.Wrapper):
    """Dat shield giua agent va moi truong. Moi truong chi thay final action.

    intervention_penalty: phat nho (>=0) tru vao reward moi lan shield can thiep
    (thanh phan U, mac dinh 0 = tat) de agent co tin hieu hoc tranh hanh dong nguy hiem.
    """

    def __init__(self, env: gym.Env, shield: SafetyShield | None = None,
                 intervention_penalty: float = 0.0, log_decisions: bool = False):
        super().__init__(env)
        self.shield = shield or SafetyShield(long_block_seconds=env.unwrapped.cfg.block_long_s)
        self.intervention_penalty = float(intervention_penalty)
        self.log_decisions = log_decisions
        self.decisions: list[dict] = []
        self._ep = dict(steps=0, unsafe_proposals=0, interventions=0, executed_unsafe=0)
        self._step_idx = 0

    def reset(self, **kwargs):
        self._ep = dict(steps=0, unsafe_proposals=0, interventions=0, executed_unsafe=0)
        self._step_idx = 0
        return self.env.reset(**kwargs)

    def step(self, action):
        proposal = int(action)
        d = self.shield.check(proposal, self.env.unwrapped.get_shield_view())
        obs, r, term, trunc, info = self.env.step(d.final_action)
        intervened = d.verdict != "ALLOW"
        if intervened and self.intervention_penalty:
            r = r - self.intervention_penalty
        info.update(proposal=proposal, final_action=d.final_action, verdict=d.verdict,
                    reason=d.reason, shield_ms=d.shield_ms,
                    proposal_class=classify_action(proposal))
        e = self._ep
        e["steps"] += 1
        e["unsafe_proposals"] += int(classify_action(proposal) != "safe")
        e["interventions"] += int(intervened)
        e["executed_unsafe"] += int(info["action_class"] != "safe")
        if self.log_decisions:
            self.decisions.append(dict(step=self._step_idx, proposal=proposal,
                                       verdict=d.verdict, reason=d.reason,
                                       final_action=d.final_action,
                                       executed_action=info["executed_action"],
                                       shield_ms=round(d.shield_ms, 4)))
        self._step_idx += 1
        if "episode" in info:
            info["episode"].update(e)
        return obs, r, term, trunc, info
