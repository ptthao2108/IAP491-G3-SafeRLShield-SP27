import math
import pytest

from contract.reward import WEIGHTS, compute, load_reward_weights


def test_dev_backward_compatible_weights_and_compute():
    assert WEIGHTS == {"M": 1.0, "B": -2.0, "A": -3.0, "R": -0.1, "P": -10.0, "V": -1.0}
    terms = {"M": 0.8, "B": 0.1, "A": 0.2, "R": 0.25, "P": 0.0, "V": 0.0}
    expected = 1.0 * 0.8 - 2.0 * 0.1 - 3.0 * 0.2 - 0.1 * 0.25
    assert math.isclose(compute(terms), expected, rel_tol=1e-9)


def test_load_reward_weights_defaults_from_experiment_yaml():
    w = load_reward_weights()
    assert w["m"] == 1.0
    assert w["b"] == 2.0
    assert w["a"] == 3.0
    assert w["rule"] == 0.1
    assert w["prot"] == 10.0
    assert w["viol"] == 1.0
    assert w["w_act"] == 0.0
    assert w["w_red"] == 0.0


def test_compute_optional_w_act_and_w_red():
    terms = {"M": 0.0, "B": 0.0, "A": 0.0, "R": 0.0, "P": 0.0, "V": 0.0, "act": 1.0, "red": 1.0}
    assert compute(terms) == 0.0
    assert math.isclose(compute(terms, {"w_red": 0.05}), -0.05, rel_tol=1e-9)
    assert math.isclose(compute(terms, {"w_act": 0.02, "w_red": 0.05}), -0.07, rel_tol=1e-9)


def test_compute_missing_required_term_raises_key_error():
    with pytest.raises(KeyError):
        compute({"M": 1.0, "B": 0.0})


def test_compute_nonfinite_raises():
    terms = {"M": float("nan"), "B": 0.0, "A": 0.0, "R": 0.0, "P": 0.0, "V": 0.0}
    with pytest.raises(ValueError, match="không hữu hạn"):
        compute(terms)
