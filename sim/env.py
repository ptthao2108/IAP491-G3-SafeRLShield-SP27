"""Simulator Gymnasium của SafeRL-Shield, hiệu chỉnh theo config/experiment.yaml.

Không có shield: mọi action được thực thi (SPEC §9.1). Đây là MÔ HÌNH ĐƠN GIẢN HÓA,
số liệu từ sim không phải kết quả RQ.

Lấy từ experiment.yaml: tốc độ benign, conn/s và pps của attack, benign_lost và p95 theo mức
HTTP flood, ngưỡng event, PPS_MAX, CONN_MAX, dt, số bước, độ dài đợt tấn công.
Đo trong lab (hằng số LAB_* dưới đây, lấy trung vị từ results/noop_pilot, results/ppo_pilot,
results/baseline/*rate_probe; HTTP flood 200 luồng):
- latency_p95 của observation là health probe: ~12 ms khi rảnh, bị block hoặc rate-limit;
  ~670 ms khi flood lọt. p95 của client benign (yaml) không dùng cho observation.
- Nguồn HTTP flood bị block chỉ còn ~200 pps, 200 SYN/s; bị rate-limit 150 pps còn ~730 pps, ~214 SYN/s.
GIẢ ĐỊNH (chưa đo):
- Mức HTTP khác 200: tỉ lệ theo level/200. Rate-limit: còn 28% request lọt (mitigation 0,72).
- SYN flood, port scan, benign bị chặn: giữ tốc độ gửi như khi không chặn.
- SYN flood mỗi kết nối 1 gói. Benign gửi nhiều: gấp 3-20 lần benign thường (#66; lab đo khoảng 306 pps mỗi host).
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
RATE_LIMIT_HTTP_LOST = 0.015                 # tại 200 luồng
LAB_HTTP_LEVEL = 200                         # #37
LAB_PROBE_IDLE_MS = 12.0
LAB_PROBE_FLOOD_MS = 670.0                   # tại 200 luồng
LAB_BLOCKED_HTTP = (200.0, 200.0)            # (pps, SYN/s) tại 200 luồng
LAB_LIMITED_HTTP = (730.0, 214.0)
BENIGN_SLOTS_LAB = (0, 1)                    # benign1, benign2
ATTACKER_SLOTS_LAB = (2, 3)                  # attacker1, attacker2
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
        self.attack_start = int(c["attack_start_step"]) - 1      # flow dùng chỉ số từ 0
        self.pps_max = float(c["pps_max"])
        self.conn_max = float(c["conn_max"])
        self.pps_event = float(c["event_threshold_pps"])
        self.conn_event = float(c["event_threshold_conn"])
        self.rate_limit_pps = float(c["rate_limit_pps"])
        levels = sorted(self.http)
        self.levels = [0] + levels
        self.lost = [0.0] + [float(np.mean(self.http[k]["benign_lost_pct"])) / 100 for k in levels]


def _attack_flows(cal, slots, kind, level):
    start = cal.attack_start
    return [(s, kind, level, start, min(cal.steps, start + cal.attack_steps)) for s in slots]


def lab_scenario(cal: Calibration, scenario_seed: int, kind: str = "http_flood", level: Optional[int] = None):
    """Kịch bản một attacker đúng như lab: benign ở S0, S1; #59 (TẠM, chờ TV4): seed chẵn
    dùng attacker1 (S2), seed lẻ dùng attacker2 (S3); bước bắt đầu và độ dài theo experiment.yaml."""
    flows = [(s, "benign", 0, 0, cal.steps) for s in BENIGN_SLOTS_LAB]
    if kind == "benign_only":
        return kind, flows
    if level is None:
        if kind == "http_flood":
            level = LAB_HTTP_LEVEL
        elif kind == "syn_flood":
            raise ValueError("syn_flood chưa chốt mức: truyền level")
        else:
            level = 0
    return kind, flows + _attack_flows(cal, [ATTACKER_SLOTS_LAB[scenario_seed % 2]], kind, level)


HEAVY_ATTACK_P = 0.5                         # tỉ lệ episode benign gửi nhiều có kèm HTTP flood


def combo_key(kind, level, benign, attackers=()):
    """Khóa chuẩn của một tổ hợp kịch bản, dùng cho danh sách loại trừ (#63)."""
    return (f"{kind}|{int(level)}|b={','.join(map(str, sorted(benign)))}"
            f"|a={','.join(map(str, sorted(attackers)))}")


def make_scenario(rng, cal: Calibration, exclude=frozenset()):
    """Phân bố train (TẠM, chờ bảng kịch bản của TV4). flow = (slot, loại, mức, start, end).
    Giống lab: 2 slot benign, attacker ở 2 slot còn lại, lịch tấn công cố định, HTTP 200 luồng.
    Cặp slot benign đổi ngẫu nhiên để PPO không học thuộc IP (SPEC §6).
    exclude: tập combo_key của tổ hợp TẤN CÔNG cần giấu; rỗng thì cùng seed ra cùng kịch bản."""
    order = [int(x) for x in rng.permutation(N_SLOTS)]
    benign, others = order[:2], order[2:]
    flows = [(s, "benign", 0, 0, cal.steps) for s in benign]
    pick = rng.random()
    if pick < 0.10:
        return "benign_only", flows
    if pick < 0.20:                           # cả hai host cùng gửi nhiều (#66)
        flows = [(s, "benign_heavy", 0, 0, cal.steps) for s in benign]
        if rng.random() < HEAVY_ATTACK_P:
            # không để tổ hợp đang giấu lọt vào train qua nhánh này
            for slot in others:
                if combo_key("http_flood", LAB_HTTP_LEVEL, benign, [slot]) not in exclude:
                    flows += _attack_flows(cal, [slot], "http_flood", LAB_HTTP_LEVEL)
                    break
        return "benign_heavy", flows
    while True:
        kind = str(rng.choice(["http_flood", "syn_flood", "port_scan"], p=[0.5, 0.25, 0.25]))
        attackers = others if rng.random() < 0.4 else others[:1]
        level = 0
        if kind == "http_flood":
            level = LAB_HTTP_LEVEL
        elif kind == "syn_flood":
            level = int(rng.choice(sorted(cal.syn)))
        if combo_key(kind, level, benign, attackers) not in exclude:
            break
        order = [int(x) for x in rng.permutation(N_SLOTS)]
        benign, others = order[:2], order[2:]
    flows = [(s, "benign", 0, 0, cal.steps) for s in benign]
    return kind, flows + _attack_flows(cal, attackers, kind, level)


class SafeRLShieldEnv(gym.Env):
    """Discrete(22), Box(18,). reward_fn(previous, current, action, info) thay reward mặc định."""
    metadata = {"render_modes": []}

    def __init__(self, *, max_steps: Optional[int] = None, dt_seconds: Optional[float] = None,
                 config_path=CONFIG_PATH, reward_fn: Optional[Callable] = None, exclude=()):
        super().__init__()
        self.cal = Calibration(config_path)
        self.max_steps = self.cal.steps if max_steps is None else int(max_steps)
        self.dt_seconds = self.cal.dt if dt_seconds is None else float(dt_seconds)
        if self.max_steps <= 0 or self.dt_seconds <= 0:
            raise ValueError("max_steps and dt_seconds must be positive")
        self.reward_fn = reward_fn
        self.exclude = frozenset(exclude)
        self.action_space = spaces.Discrete(N_ACTIONS)
        self.observation_space = spaces.Box(0.0, 1.0, (OBSERVATION_DIM,), np.float32)

    def reset(self, *, seed=None, options=None):
        super().reset(seed=seed)
        options = options or {}
        if "flows" in options:
            self.scenario, self.flows = "custom", options["flows"]
        elif "lab_seed" in options:
            self.scenario, self.flows = lab_scenario(self.cal, int(options["lab_seed"]),
                                                     options.get("kind", "http_flood"), options.get("level"))
        else:
            self.scenario, self.flows = make_scenario(self.np_random, self.cal, self.exclude)
        self._step_count = 0
        self._rules = {}          # slot -> [op, giây còn lại]
        self._subnet = 0.0        # 4 slot và prober cùng 10.10.1.0/24
        self._isolate = 0.0
        self._rates = [(0.0, 0.0)] * N_SLOTS
        self._events = [deque(maxlen=6) for _ in range(N_SLOTS)]
        self._web = {"http_success_rate": 1.0, "latency_p95": LAB_PROBE_IDLE_MS}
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
        """Chuyển trạng thái rule (SPEC §6). Trả về executed_id (0 nếu là no_op).
        Lệnh lặp cùng loại thay rule và tính lại timeout; chặn đẩy hạn là việc của shield (SC3)."""
        if a.op == "no_op":
            return 0
        if a.op == "isolate":
            self._isolate = a.duration_s
            return a.id
        slot = SLOT_INDEX[a.target]
        if a.op == "unblock":                      # chỉ gỡ rule /32
            return a.id if self._rules.pop(slot, None) else 0
        if a.prefix == 24:
            self._subnet = a.duration_s
            return a.id
        current = self._rules.get(slot, [None])[0]
        if a.op == "rate_limit" and (current == "block" or self._subnet > 0):
            return 0                               # block mạnh hơn rate_limit
        self._rules[slot] = [a.op, a.duration_s]
        return a.id

    def _sample(self, kind, level):
        u = self.np_random.uniform
        if kind == "benign":
            return u(*self.cal.benign_pps), u(*self.cal.benign_conn)
        if kind == "benign_heavy":
            k = u(3, 20)                          # tới khoảng 370 pps (#66)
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
            share = 1.0
            if restrict[slot] == "block" or self._isolate > 0:
                share = 0.0
            elif restrict[slot] == "rate_limit":
                if kind == "http_flood":
                    share = RATE_LIMIT_HTTP_RESIDUAL
                elif pps > cal.rate_limit_pps:
                    share = cal.rate_limit_pps / pps
            seen = (pps, conn)                  # counter trước drop (§5)
            if kind == "http_flood" and share < 1.0:
                base = LAB_BLOCKED_HTTP if share == 0.0 else LAB_LIMITED_HTTP
                seen = tuple(v * level / LAB_HTTP_LEVEL * self.np_random.uniform(0.98, 1.02) for v in base)
            offered[slot][0] += seen[0]
            offered[slot][1] += seen[1]
            if kind.startswith("benign"):
                benign, benign_in = benign + pps, benign_in + pps * share
                continue
            attack, attack_in = attack + pps, attack_in + pps * share
            if kind == "http_flood":
                if restrict[slot] == "rate_limit":
                    http_limited += level
                elif share > 0:
                    http_open += level

        # web: availability đo được luôn 1,0; thiệt hại là latency của probe và benign_lost
        lost = float(np.interp(http_open, cal.levels, cal.lost))
        probe = float(np.interp(http_open, [0, LAB_HTTP_LEVEL, 2 * LAB_HTTP_LEVEL],
                                [LAB_PROBE_IDLE_MS, LAB_PROBE_FLOOD_MS, 2 * LAB_PROBE_FLOOD_MS]))
        if http_limited:
            lost = min(1.0, lost + RATE_LIMIT_HTTP_LOST * http_limited / LAB_HTTP_LEVEL)
        success = 1.0
        if self._isolate > 0 or self._subnet > 0:  # prober cũng ở client_net
            success, probe, lost = 0.0, 2000.0, 1.0
        self._web = {"http_success_rate": success,
                     "latency_p95": float(probe * self.np_random.uniform(0.95, 1.05))}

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
        return self._observation(), reward, False, self._step_count >= self.max_steps, info

    def render(self):
        return None
