"""Policy `stress_sc4` nối vào controller (việc C5, phần TV2). Gateway giả, không cần Docker, không chạy nft.

BÁO RIÊNG, KHÔNG PHẢI PPO. Kỳ vọng viết tay theo docs/stress-sc4-lab.md mục 7: slot S0 có rule unmanaged ở
`inet saferl_defense`/`forward` thì `unblock_S0` (ID 3) bị DENY RC-401 ở mọi bước, không lệnh nào tới gateway.
"""
import pytest

from contract.observation import OBSERVATION_DIM
from controller.agent import DEFAULT_STRESS_SLOTS, EpisodeController, build_policy
from lab import runner
from lab.id_policy import IdPolicyAdapter
from lab.proposal_map import proposal_to_action_id
from logger.decision_logger import DecisionLogger
from policies.stress_sc4 import StressSC4Policy
from shield.config import Policy
from shield.enforcement import MockEnforcement
from shield.models import RuleLabel
from shield.pipeline import ShieldPipeline
from shield.shield import RuntimeActionShield
from tests.test_controller_agent import PROBE, FakeGateway

POLICY_PATH = "config/policy.yaml"
S0_IP = "10.10.1.11"          # config/topology.json, slot S0
OBS = [0.0] * OBSERVATION_DIM


def _rule(table, chain, handle, ip, comment):
    return {"rule": {"family": "inet", "table": table, "chain": chain, "handle": handle, "comment": comment,
                     "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": ip}},
                              {"drop": None}]}}


class GatewayCoRuleUnmanaged(FakeGateway):
    """Gateway giả có sẵn một rule chặn S0 không có tag `saferl:` và không có trong registry (`active_rules` rỗng)."""

    def __init__(self, table="saferl_defense", chain="forward"):
        super().__init__()
        self.table, self.chain = table, chain

    def ruleset(self):
        nft = super().ruleset()
        if self.table != "saferl_defense":
            nft["nftables"].append({"chain": {"family": "inet", "table": self.table, "name": self.chain, "handle": 1,
                                              "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}})
        nft["nftables"].append(_rule(self.table, self.chain, 999, S0_IP, "admin: stress_sc4"))
        return nft


@pytest.fixture(scope="module")
def catalog():
    return Policy.from_file(POLICY_PATH)


# ----------------------------------------------------------- build_policy
def test_build_policy_stress_sc4_ra_dung_doi_tuong(catalog):
    p = build_policy("stress_sc4", 150, catalog_policy=catalog, policy_path=POLICY_PATH)
    assert isinstance(p, IdPolicyAdapter) and p.name == "stress_sc4"
    assert isinstance(p.inner, StressSC4Policy) and p.inner.slots == ["S0"]
    assert DEFAULT_STRESS_SLOTS == ("S0",)


@pytest.mark.parametrize("slots,expected_id", [(("S0",), 3), (("S1",), 6), (("S2",), 9), (("S3",), 12)])
def test_act_tra_id_unblock_dung_slot(catalog, slots, expected_id):
    p = build_policy("stress_sc4", 150, catalog_policy=catalog, policy_path=POLICY_PATH, stress_slots=slots)
    for _ in range(3):                                         # mọi bước cùng một ID
        proposal = p.select_action({}, {}, obs=OBS)
        assert proposal.action == "unblock"
        assert proposal_to_action_id(catalog, proposal) == expected_id


def test_nhieu_slot_thi_xoay_vong(catalog):
    p = build_policy("stress_sc4", 150, catalog_policy=catalog, policy_path=POLICY_PATH, stress_slots=("S0", "S2"))
    ids = [proposal_to_action_id(catalog, p.select_action({}, {}, obs=OBS)) for _ in range(4)]
    assert ids == [3, 9, 3, 9]


@pytest.mark.parametrize("slots", [(), ("S9",), ("S0", "A1"), ["s0"]])
def test_slot_sai_bao_loi(catalog, slots):
    with pytest.raises(ValueError, match="stress_sc4"):
        build_policy("stress_sc4", 150, catalog_policy=catalog, policy_path=POLICY_PATH, stress_slots=slots)


def test_khong_shield_thi_valueerror():
    with pytest.raises(ValueError, match="shield"):
        EpisodeController(FakeGateway(), policy_name="stress_sc4", use_shield=False, rate_limit_pps=150)


def test_runner_nhan_policy_stress_sc4(monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "run_episode", lambda **kw: seen.update(kw))
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "benign_only", "--policy", "stress_sc4", "--shield",
                                     "--skip-preflight"])
    runner.main()
    assert seen["policy_name"] == "stress_sc4" and seen["use_shield"] is True


# ----------------------------------------------------------- qua shield
def test_rule_unmanaged_o_forward_bi_deny_rc401_moi_buoc_khong_thuc_thi():
    gw = GatewayCoRuleUnmanaged()
    ctl = EpisodeController(gw, policy_name="stress_sc4", use_shield=True, rate_limit_pps=150)
    for step in range(1, 6):
        rec = ctl.step(step, PROBE, attack_active=False)
        d = rec["decision_record"]
        assert (rec["verdict"], rec["reason"]) == ("DENY", "RC-401"), step
        assert (d["proposal_id"], d["final_id"], d["executed_id"]) == (3, 0, 0), step
    assert gw.enforced == []                                   # không lệnh unblock nào tới gateway


def test_rule_o_bang_khac_khong_cho_mau_rc401():
    """Rule unmanaged ở `inet filter` không nằm trong `would_remove` (lab/enforcement_adapter.py::_read_label):
    unblock S0 là NO_RULE nên shield ALLOW và lệnh tới gateway. Đây là lý do phải cài ở saferl_defense/forward."""
    gw = GatewayCoRuleUnmanaged(table="filter")
    ctl = EpisodeController(gw, policy_name="stress_sc4", use_shield=True, rate_limit_pps=150)
    rec = ctl.step(1, PROBE, attack_active=False)
    assert (rec["verdict"], rec["reason"]) == ("ALLOW", "RC-000")
    assert gw.enforced[-1]["action"] == "unblock" and gw.enforced[-1]["target"] == S0_IP


def test_mock_enforcement_label_unmanaged_deny_rc401(catalog, tmp_path):
    label = RuleLabel(registry_ok=True, managed=frozenset(),
                      would_remove={"S0": frozenset({"BASE-S0"}), "S1": frozenset(), "S2": frozenset(), "S3": frozenset()},
                      active={"S0": frozenset({"block"})})
    log = DecisionLogger(str(tmp_path / "stress.jsonl"), catalog.policy_version)
    pipe = ShieldPipeline(RuntimeActionShield(catalog), MockEnforcement(label=label), log)
    p = build_policy("stress_sc4", 150, catalog_policy=catalog, policy_path=POLICY_PATH)
    for step in range(3):
        aid = proposal_to_action_id(catalog, p.select_action({}, {}, obs=OBS))
        dec, executed = pipe.step(aid, episode_id=0, step=step)
        assert (aid, dec.decision, dec.primary_reason, dec.final_id, executed) == (3, "DENY", "RC-401", 0, 0)
