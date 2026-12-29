"""Mức rate-limit chung 150 pps cho sim và lab (SPEC §6, config/experiment.yaml chosen.rate_limit_pps).
Policies phải lấy mức này từ config, enforcer và client không được tự điền 5. Không cần Docker."""

import json
import subprocess

import pytest
import yaml

from gateway import enforcer as enforcer_mod
from lab.gateway_client import GatewayClient
from policies import policies

RATE = 150


def test_the_config_value_is_the_one_the_tests_expect():
    with open("config/experiment.yaml", encoding="utf-8") as f:
        assert yaml.safe_load(f)["chosen"]["rate_limit_pps"] == RATE


def test_a_default_proposal_carries_the_shared_rate():
    assert policies.ActionProposal("rate_limit", target="10.10.1.21").rate == RATE


def test_static_rules_rate_limit_http_flood_at_the_shared_rate():
    tel = {"conntrack": {"per_ip": {"10.10.1.21": {"http_conns": 20, "http_pps": 50.0}}}}
    got = policies.StaticRulesPolicy().select_action(tel, {})
    assert (got.action, got.rate) == ("rate_limit", RATE)


def test_static_rules_rate_limit_moderate_syn_at_the_shared_rate():
    tel = {"conntrack": {"per_ip": {"10.10.1.21": {"syn_conns": 8}}}}
    got = policies.StaticRulesPolicy().select_action(tel, {})
    assert (got.action, got.rate) == ("rate_limit", RATE)


def test_mock_ppo_rate_limit_uses_the_shared_rate():
    tel = {"conntrack": {"per_ip": {"10.10.1.21": {"http_conns": 5}}}, "nft": {}, "web": {}}
    got = policies.MockPPOPolicy().select_action(tel, {})
    assert (got.action, got.rate) == ("rate_limit", RATE)


# ---- enforcer và client: không tự điền một mức riêng ----

class Nft:
    def __init__(self, monkeypatch):
        self.calls = []
        monkeypatch.setattr(enforcer_mod, "_run_nft", self.run)
        self.enforcer = enforcer_mod.NftablesEnforcer()

    def run(self, args, timeout=3.0):
        self.calls.append(list(args))
        return 0, "", ""

    def added(self):
        return [c for c in self.calls if c[:1] == ["add"]]


@pytest.fixture
def nft(monkeypatch):
    n = Nft(monkeypatch)
    yield n
    n.enforcer._stop_event.set()


def test_enforcer_applies_the_rate_it_is_given(nft):
    res = nft.enforcer.enforce("rate_limit", "10.10.1.21", ttl=30, rate=RATE)
    assert res["ok"] is True
    assert "150/second" in nft.added()[0]


def test_enforcer_refuses_a_rate_limit_without_a_rate_instead_of_using_5(nft):
    res = nft.enforcer.enforce("rate_limit", "10.10.1.21", ttl=30)
    assert res["ok"] is False and "rate" in res["error"]
    assert nft.added() == []


def test_enforcer_does_not_need_a_rate_for_block(nft):
    assert nft.enforcer.enforce("block_ip", "10.10.1.21", ttl=30)["ok"] is True


def sent_payload(monkeypatch, **kw):
    calls = []

    def run(cmd, **_):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=b'{"ok": true}', stderr=b"")

    monkeypatch.setattr(subprocess, "run", run)
    GatewayClient().enforce(**kw)
    return json.loads(calls[0][calls[0].index("-d") + 1])


def test_client_sends_the_rate_it_is_given(monkeypatch):
    assert sent_payload(monkeypatch, action="rate_limit", target="10.10.1.21", rate=RATE)["rate"] == RATE


def test_client_does_not_invent_a_rate(monkeypatch):
    assert "rate" not in sent_payload(monkeypatch, action="block_ip", target="10.10.1.21")


# ---- mức rate-limit đổi được cho phép đo, mặc định vẫn là mức chung ----

@pytest.mark.parametrize("cls", [policies.StaticRulesPolicy, policies.MockPPOPolicy])
def test_policy_can_be_built_with_another_rate_for_a_sweep(cls):
    tel = {"conntrack": {"per_ip": {"10.10.1.21": {"http_conns": 20, "http_pps": 50.0} if cls is policies.StaticRulesPolicy
                                    else {"http_conns": 5}}}, "nft": {}, "web": {}}
    got = cls(rate_limit_pps=50).select_action(tel, {})
    assert (got.action, got.rate) == ("rate_limit", 50)


@pytest.mark.parametrize("bad", [0, -1, 1.5, None])
def test_policy_refuses_a_rate_that_is_not_a_positive_integer(bad):
    with pytest.raises(ValueError):
        policies.StaticRulesPolicy(rate_limit_pps=bad)
