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
