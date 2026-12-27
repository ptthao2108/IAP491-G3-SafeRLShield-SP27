import numpy as np
from sim.env import SafeRLShieldEnv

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

def test_episode_terminates_at_configured_horizon():
    env = SafeRLShieldEnv(max_steps=2)
    env.reset(seed=1)
    _, _, terminated, _, _ = env.step(0)
    assert terminated is False
    _, _, terminated, _, _ = env.step(0)
    assert terminated is True
    env.close()


def test_rule_transitions_follow_spec():
    env = SafeRLShieldEnv()
    env.reset(seed=1, options={"flows": [(2, "http_flood", 200, 0, 200)]})
    assert env.step(7)[4]["executed_id"] == 7     # rate_limit S2
    assert env.step(8)[4]["executed_id"] == 8     # nâng lên block
    assert env.step(8)[4]["executed_id"] == 0     # không gia hạn
    assert env.step(7)[4]["executed_id"] == 0     # không hạ cấp


def test_scenario_seed_is_reproducible():
    def run():
        env = SafeRLShieldEnv()
        env.reset(seed=123)
        return np.stack([env.step(i % 22)[0] for i in range(200)])
    assert np.array_equal(run(), run())
