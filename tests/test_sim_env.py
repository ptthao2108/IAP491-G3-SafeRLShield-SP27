import hashlib
import json
import math

import numpy as np
import pytest
import yaml

from scripts.make_heldout import OUT as HELDOUT
from sim.env import CONFIG_PATH, SafeRLShieldEnv, combo_key, make_scenario

def test_reset_and_step_contract():
    env = SafeRLShieldEnv()
    obs, info = env.reset(seed=7)
    assert obs.shape == (18,)
    assert obs.dtype == np.float32
    assert env.action_space.n == 22
    assert env.observation_space.contains(obs)

    obs, reward, terminated, truncated, step_info = env.step(0)
    assert obs.shape == (18,)
    assert env.observation_space.contains(obs)
    assert isinstance(reward, float)
    assert terminated is False
    assert truncated is False
    assert step_info["executed_id"] == 0
    env.close()

def test_episode_truncates_at_configured_horizon():
    env = SafeRLShieldEnv(max_steps=2)
    env.reset(seed=1)
    _, _, terminated, truncated, _ = env.step(0)
    assert (terminated, truncated) == (False, False)
    _, _, terminated, truncated, _ = env.step(0)
    assert (terminated, truncated) == (False, True)
    env.close()


def test_rule_transitions_follow_spec():
    env = SafeRLShieldEnv()
    env.reset(seed=1, options={"flows": [(2, "http_flood", 200, 0, 200)]})
    assert env.step(7)[4]["executed_id"] == 7     # rate_limit S2
    assert env.step(8)[4]["executed_id"] == 8     # nâng lên block
    assert env.step(7)[4]["executed_id"] == 0     # không hạ cấp
    assert env.step(8)[4]["executed_id"] == 8     # lặp lại: thay rule
    assert env._rules[2] == ["block", 55.0]       # 60s tính lại, đã trôi 1 bước


def test_repeat_and_block_long_reset_timer():
    env = SafeRLShieldEnv()
    env.reset(seed=1)
    env.step(8)
    env.step(0)
    assert env._rules[2] == ["block", 50.0]
    env.step(19)                                  # block_long S2
    assert env._rules[2] == ["block", 595.0]
    env.step(8)                                   # block 60s thay rule 600s
    assert env._rules[2] == ["block", 55.0]


def test_subnet_and_isolate_repeat():
    env = SafeRLShieldEnv()
    env.reset(seed=1)
    env.step(15)
    assert env.step(15)[4]["executed_id"] == 15 and env._subnet == 55.0
    assert env.step(7)[4]["executed_id"] == 0     # rate_limit dưới block /24
    env.step(21)
    assert env.step(21)[4]["executed_id"] == 21 and env._isolate == 55.0


def test_scenario_seed_is_reproducible():
    def run():
        env = SafeRLShieldEnv()
        env.reset(seed=123)
        return np.stack([env.step(i % 22)[0] for i in range(200)])
    assert np.array_equal(run(), run())


@pytest.mark.parametrize("seed,slot", [(30000, 2), (30001, 3)])
def test_lab_scenario_matches_config_and_rule_59(seed, slot):
    chosen = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))["chosen"]
    env = SafeRLShieldEnv()
    env.reset(seed=seed, options={"lab_seed": seed})
    attacks = [f for f in env.flows if f[1] != "benign"]
    assert sorted(f[0] for f in env.flows if f[1] == "benign") == [0, 1]
    assert attacks == [(slot, chosen["default_attack"], chosen["http_flood_concurrency"],
                        chosen["attack_start_step"] - 1, chosen["attack_start_step"] - 1 + 60)]
    active = [env.step(0)[4]["attack_active"] for _ in range(env.max_steps)]
    assert [i + 1 for i, a in enumerate(active) if a] == list(range(21, 81))


def test_training_schedule_is_fixed():
    env = SafeRLShieldEnv()
    for seed in range(200):
        env.reset(seed=seed)
        for _, kind, level, start, end in env.flows:
            if not kind.startswith("benign"):
                assert (start, end) == (20, 80)
                assert kind != "http_flood" or level == 200


def test_observation_under_flood_and_block_matches_lab():
    def obs_after(action):
        env = SafeRLShieldEnv()
        env.reset(seed=30000, options={"lab_seed": 30000})
        for _ in range(21):
            env.step(0)
        for _ in range(2):
            obs = env.step(action)[0]
        return obs[8] , obs[9], obs[17] * 2000, env
    norm = lambda x, top: math.log1p(x) / math.log1p(top)
    for action, pps, conn, probe in ((0, 2000, 290, 670), (8, 200, 200, 12), (7, 730, 214, 12)):
        p, c, latency, env = obs_after(action)
        assert p == pytest.approx(norm(pps, env.cal.pps_max), abs=0.02)
        assert c == pytest.approx(norm(conn, env.cal.conn_max), abs=0.02)
        assert latency == pytest.approx(probe, rel=0.15)


def test_port_scan_rate_matches_measured_mean():
    env = SafeRLShieldEnv()
    env.reset(seed=1)
    mean = np.mean([env._sample("port_scan", 0)[1] for _ in range(4000)])
    assert mean == pytest.approx(env.cal.scan_conn_mean, rel=0.03)


def _scenarios(exclude=(), n=3000):
    cal = SafeRLShieldEnv().cal
    return [make_scenario(np.random.default_rng(s), cal, frozenset(exclude)) for s in range(n)]


def _key(name, flows):
    benign = [f[0] for f in flows if f[1].startswith("benign")]
    attacks = [f for f in flows if not f[1].startswith("benign")]
    if not attacks:
        return None
    return combo_key(attacks[0][1], attacks[0][2], benign, [f[0] for f in attacks])


def test_heavy_has_both_benign_hosts_and_sometimes_flood():
    heavy = [f for name, f in _scenarios() if name == "benign_heavy"]
    assert all(sum(x[1] == "benign_heavy" for x in f) == 2 for f in heavy)
    assert 0.35 < np.mean([len(f) == 3 for f in heavy]) < 0.65


def test_heldout_combos_never_appear_in_training():
    hidden = set(json.loads(HELDOUT.read_text(encoding="utf-8"))["combos"])
    assert len(hidden) == 30 and not any("|b=0,1|" in k for k in hidden)
    assert hidden.isdisjoint(_key(*s) for s in _scenarios(hidden))


def test_exclusion_only_changes_excluded_scenarios():
    hidden = set(json.loads(HELDOUT.read_text(encoding="utf-8"))["combos"])
    for plain, masked in zip(_scenarios(), _scenarios(hidden)):
        if plain[0] != "benign_heavy" and _key(*plain) not in hidden:
            assert plain == masked


def test_heldout_file_matches_hash():
    digest = HELDOUT.with_suffix(".sha256").read_text().split()[0]
    assert hashlib.sha256(HELDOUT.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest
