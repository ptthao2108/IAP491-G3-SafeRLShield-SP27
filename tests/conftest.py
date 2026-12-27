import pytest

from shield.config import Policy
from shield.shield import RuntimeActionShield
from tests.helpers import POLICY_PATH, HealthyShield


@pytest.fixture(scope="session")
def policy():
    return Policy.from_file(POLICY_PATH)


@pytest.fixture()
def shield(policy):
    return HealthyShield(policy)
