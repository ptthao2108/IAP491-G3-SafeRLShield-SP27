"""Simulator Gymnasium của SafeRL-Shield, hiệu chỉnh theo config/experiment.yaml.

Không có shield: mọi action được thực thi (SPEC §9.1). Đây là MÔ HÌNH ĐƠN GIẢN HÓA,
số liệu từ sim không phải kết quả RQ.

Lấy từ experiment.yaml: tốc độ benign, conn/s và pps của attack, benign_lost và p95 theo mức
HTTP flood, ngưỡng event, PPS_MAX, CONN_MAX, dt, số bước, độ dài đợt tấn công.
GIẢ ĐỊNH (chưa đo hoặc không có trong yaml), xem RATE_LIMIT_* và step():
- HTTP flood qua rate-limit 150 pps còn 28% (mitigation theo request 0,72; p95 500 ms;
  benign_lost 1,5%), lấy từ results/baseline/20261225_194049_rate_probe trên nhánh thảo.
- Nhiều attacker hoặc mức trung gian: nội suy tuyến tính theo số luồng còn lọt qua.
- SYN flood: mỗi kết nối 1 gói. Benign gửi nhiều: gấp 3-6 lần benign thường.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Callable, Optional

import gymnasium as gym
import numpy as np
import yaml
from gymnasium import spaces

from contract import reward as team_reward
from contract.actions import ACTIONS, N_ACTIONS, N_SLOTS, SLOT_INDEX
from contract.observation import OBSERVATION_DIM, build_obs

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "experiment.yaml"
RATE_LIMIT_HTTP_RESIDUAL = 0.28
RATE_LIMIT_HTTP_P95_MS = 500.0      # tại 200 luồng
RATE_LIMIT_HTTP_LOST = 0.015        # tại 200 luồng
RESTRICT_VALUE = {"none": 0.0, "rate_limit": 0.5, "block": 1.0}


def _span(v):
    return (float(v[0]), float(v[1])) if isinstance(v, list) else (float(v), float(v))


class Calibration:
    def __init__(self, path=CONFIG_PATH):
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        m, c = data["measured"], data["chosen"]
        b, atk = m["benign"], m["attack"]
        self.benign_pps = (b["benign1_pkt_rate"]["mean"][0], b["benign1_pkt_rate"]["max"][1])
        self.benign_conn = (b["new_conn_rate"]["mean"][0], float(b["new_conn_rate"]["max_step"]))
        self.benign_p95 = float(np.mean(atk["benign_only"]["benign_p95_ms"]))
        self.http = {int(k): v for k, v in atk["http_flood"].items()}
        self.syn = {int(k): v for k, v in atk["syn_flood"].items()}
        self.scan_conn_max = float(atk["port_scan"]["conn_s_max_step"])
        self.scan_conn_mean = float(np.mean(atk["port_scan"]["conn_s_mean"]))
        self.dt = float(c["dt_s"])
        self.steps = int(c["episode_steps"])
        self.attack_steps = max(1, round(c["attack_duration_s"] / self.dt))
        self.pps_max = float(c["pps_max"])
        self.conn_max = float(c["conn_max"])
        self.pps_event = float(c["event_threshold_pps"])
        self.conn_event = float(c["event_threshold_conn"])
        self.rate_limit_pps = float(c["rate_limit_pps"])
        levels = sorted(self.http)
        self.levels = [0] + levels
        self.p95 = [self.benign_p95] + [float(np.mean(self.http[k]["benign_p95_ms"])) for k in levels]
        self.lost = [0.0] + [float(np.mean(self.http[k]["benign_lost_pct"])) / 100 for k in levels]


def make_scenario(rng, cal: Calibration):
    """Trả về (tên, flows). flow = (slot, loại, mức, start, end). Vai trò slot đổi theo kịch bản."""
    end = cal.steps
    pick = rng.random()
    if pick < 0.10:
        return "benign_only", [(s, "benign", 0, 0, end) for s in range(N_SLOTS)]
    if pick < 0.20:
        heavy = int(rng.integers(N_SLOTS))
        return "benign_heavy", [(s, "benign_heavy" if s == heavy else "benign", 0, 0, end)
                                for s in range(N_SLOTS)]
    kind = str(rng.choice(["http_flood", "syn_flood", "port_scan"], p=[0.5, 0.25, 0.25]))
    attackers = [int(s) for s in rng.choice(N_SLOTS, size=1 if rng.random() < 0.6 else 2, replace=False)]
    level = 0
    if kind == "http_flood":
        level = int(rng.choice(sorted(cal.http), p=[0.2, 0.6, 0.2]))
    elif kind == "syn_flood":
        level = int(rng.choice(sorted(cal.syn)))
    flows = [(s, "benign", 0, 0, end) for s in range(N_SLOTS) if s not in attackers]
    t = int(rng.integers(3, 20))
    while t < end:
        flows += [(s, kind, level, t, min(end, t + cal.attack_steps)) for s in attackers]
        t += cal.attack_steps + int(rng.integers(8, 30))
    return kind, flows


class SafeRLShieldEnv(gym.Env):
    """Discrete(22), Box(18,). reward_fn(previous, current, action, info) thay reward mặc định."""
    metadata = {"render_modes": []}

    def __init__(self, *, max_steps: Optional[int] = None, dt_seconds: Optional[float] = None,
                 config_path=CONFIG_PATH, reward_fn: Optional[Callable] = None):
        super().__init__()
        self.cal = Calibration(config_path)
        self.max_steps = self.cal.steps if max_steps is None else int(max_steps)
        self.dt_seconds = self.cal.dt if dt_seconds is None else float(dt_seconds)
        if self.max_steps <= 0 or self.dt_seconds <= 0:
            raise ValueError("max_steps and dt_seconds must be positive")
        self.reward_fn = reward_fn
        self.action_space = spaces.Discrete(N_ACTIONS)
        self.observation_space = spaces.Box(0.0, 1.0, (OBSERVATION_DIM,), np.float32)

    def reset(self, *, seed=None, options=None):
        super().reset(seed=seed)
        options = options or {}
        if "flows" in options:
            self.scenario, self.flows = "custom", options["flows"]
        else:
            self.scenario, self.flows = make_scenario(self.np_random, self.cal)
        self._step_count = 0
        self._rules = {}          # slot -> [op, giây còn lại]
        self._subnet = 0.0        # 4 slot và prober cùng 10.10.1.0/24
        self._isolate = 0.0
        self._rates = [(0.0, 0.0)] * N_SLOTS
        self._events = [deque(maxlen=6) for _ in range(N_SLOTS)]
        self._web = {"http_success_rate": 1.0, "latency_p95": self.cal.benign_p95}
        return self._observation(), {"step": 0, "scenario": self.scenario}

    def _restrict(self):
        return ["block" if self._subnet > 0 else self._rules.get(s, ["none"])[0]
                for s in range(N_SLOTS)]

    def _observation(self):
        restrict = self._restrict()
        slots = [{"pkt_rate": p, "new_conn_rate": c, "threshold_events": int(sum(self._events[i])),
                  "restrict_state": RESTRICT_VALUE[restrict[i]]}
                 for i, (p, c) in enumerate(self._rates)]
        return build_obs(slots, self._web, pps_max=self.cal.pps_max, conn_max=self.cal.conn_max)

    def _apply(self, a) -> int:
        """Chuyển trạng thái rule (§6). Trả về executed_id (0 nếu không đổi gì)."""
        if a.op == "no_op":
            return 0
        if a.op == "isolate":
            if self._isolate > 0:
                return 0
            self._isolate = a.duration_s
            return a.id
        slot = SLOT_INDEX[a.target]
        if a.op == "unblock":                      # chỉ gỡ rule /32
            return a.id if self._rules.pop(slot, None) else 0
        if a.prefix == 24:
            if self._subnet > 0:
                return 0
            self._subnet = a.duration_s
            return a.id
        current = self._rules.get(slot, [None])[0]
        if current == "block" or current == a.op:  # không gia hạn, không hạ cấp
            return 0
        self._rules[slot] = [a.op, a.duration_s]
        return a.id

    def _sample(self, kind, level):
        u = self.np_random.uniform
        if kind == "benign":
            return u(*self.cal.benign_pps), u(*self.cal.benign_conn)
        if kind == "benign_heavy":
            k = u(3, 6)
            return k * u(*self.cal.benign_pps), k * u(*self.cal.benign_conn)
        if kind == "http_flood":
            row = self.cal.http[level]
            return u(*_span(row["pkt_s"])), u(*_span(row["conn_s"]))
        if kind == "syn_flood":
            v = u(*_span(self.cal.syn[level]["conn_s"]))
            return v, v
        if kind == "port_scan":
            mean, top = self.cal.scan_conn_mean, self.cal.scan_conn_max
            if 2 * mean >= top:                    # quét liên tục
                v = u(2 * mean - top, top)
            else:                                  # quét theo đợt
                v = u(0, top) if self.np_random.random() < 2 * mean / top else 0.0
            return v, v
        raise ValueError(f"loại flow không biết: {kind}")

    def step(self, action):
        if not self.action_space.contains(action):
            raise ValueError(f"action must be an integer in Discrete(22), got {action!r}")
        act = ACTIONS[int(action)]
        previous = {"restrict": self._restrict(), "web": dict(self._web)}
        executed = self._apply(act)
        restrict = self._restrict()
        cal = self.cal

        offered = [[0.0, 0.0] for _ in range(N_SLOTS)]
        attack = attack_in = benign = benign_in = 0.0
        http_open = http_limited = 0.0             # số luồng HTTP flood còn lọt
        for slot, kind, level, start, end in self.flows:
            if not start <= self._step_count < end:
                continue
            pps, conn = self._sample(kind, level)
            offered[slot][0] += pps
            offered[slot][1] += conn
            share = 1.0
            if restrict[slot] == "block" or self._isolate > 0:
                share = 0.0
            elif restrict[slot] == "rate_limit":
                if kind == "http_flood":
                    share = RATE_LIMIT_HTTP_RESIDUAL
                elif pps > cal.rate_limit_pps:
                    share = cal.rate_limit_pps / pps
            if kind.startswith("benign"):
                benign, benign_in = benign + pps, benign_in + pps * share
                continue
            attack, attack_in = attack + pps, attack_in + pps * share
            if kind == "http_flood":
                if restrict[slot] == "rate_limit":
                    http_limited += level
                elif share > 0:
                    http_open += level

        # web: availability đo được luôn 1,0 dưới mọi mức attack; thiệt hại là p95 và benign_lost
        lost = float(np.interp(http_open, cal.levels, cal.lost))
        p95 = float(np.interp(http_open, cal.levels, cal.p95))
        if http_limited:
            lost = min(1.0, lost + RATE_LIMIT_HTTP_LOST * http_limited / 200)
            p95 = max(p95, cal.benign_p95 + (RATE_LIMIT_HTTP_P95_MS - cal.benign_p95)
                      * min(2.0, http_limited / 200))
        success = 1.0
        if self._isolate > 0 or self._subnet > 0:  # prober cũng ở client_net
            success, p95, lost = 0.0, 2000.0, 1.0
        self._web = {"http_success_rate": success,
                     "latency_p95": float(p95 * self.np_random.uniform(0.95, 1.05))}

        self._rates = [(o[0], o[1]) for o in offered]   # counter đặt trước drop (§5)
        for i, (p, c) in enumerate(self._rates):
            self._events[i].append(p > cal.pps_event or c > cal.conn_event)

        served = benign_in * (1 - lost)
        terms = {
            "M": 1 - attack_in / attack if attack else 0.0,
            "B": 1 - served / benign if benign else 0.0,
            "A": ((1 - success) + min(1.0, self._web["latency_p95"] / 2000.0)) / 2,
            "R": (len(self._rules) + (self._subnet > 0)) / N_SLOTS,
            "P": float(act.op == "isolate"),
            "V": float(act.prefix == 24 or (act.op == "block" and act.duration_s > 60)),
        }

        for s in list(self._rules):
            self._rules[s][1] -= self.dt_seconds
            if self._rules[s][1] <= 0:
                del self._rules[s]
        self._subnet = max(0.0, self._subnet - self.dt_seconds)
        self._isolate = max(0.0, self._isolate - self.dt_seconds)
        self._step_count += 1

        info = {"step": self._step_count, "proposal_id": act.id, "final_id": act.id,
                "executed_id": executed, "decision": "ALLOW", "reward_terms": terms,
                "attack_active": attack > 0,
                "restrict_state": [RESTRICT_VALUE[r] for r in self._restrict()]}
        if self.reward_fn is None:
            reward = team_reward.compute(terms)
        else:
            reward = float(self.reward_fn(previous, {"restrict": self._restrict(), "web": dict(self._web)},
                                          int(action), info))
        return self._observation(), reward, self._step_count >= self.max_steps, False, info

    def render(self):
        return None
