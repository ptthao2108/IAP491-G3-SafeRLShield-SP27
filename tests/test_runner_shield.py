"""lab/runner.py với --shield: policy -> action ID -> ShieldPipeline -> adapter -> gateway. Không cần Docker (gateway giả)."""
import csv
import json

import pytest

from lab import enforcement_adapter, runner
from logger.decision_logger import read_log
from logger.log_schema import validate_file
from tests.test_runner import Lab

A1, C1 = "10.10.1.21", "10.10.1.11"
HTTP_FLOOD = {A1: {"http_pps": 40.0, "http_conns": 20}}                       # StaticRulesPolicy -> rate_limit A1
SEVERE = {A1: {"unique_dports": 25, "scan_pps": 25.0, "syn_pps": 40.0, "syn_conns": 20}}   # MockPPO -> block_subnet /24


class ShieldLab(Lab):
    """Gateway giả trả lại đúng lệnh như enforcer thật, và nft chỉ có chain forward rỗng."""

    def __init__(self, monkeypatch, tmp_path):
        super().__init__(monkeypatch, tmp_path)
        self.registry = {}
        self.state_error = None
        self.nft_rules = []
        monkeypatch.setattr(enforcement_adapter, "nft_snapshot", self.nft_snapshot)

    def nft_snapshot(self, container):
        chain = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                           "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}
        return {"t": 0.0, "nft": {"nftables": [chain, *self.nft_rules]}}

    def state(self):
        if self.state_error:
            raise self.state_error
        return {"active_rules": self.registry}

    def enforce(self, **kw):
        self.enforced.append(kw)
        out = {"ok": True, "action": kw["action"], "target": kw["target"], "enforce_ms": 1.0}
        if kw["action"] != "unblock":
            out["ttl"] = kw["ttl"]
        return out

    def run_shield(self, policy, steps=1, scenario="benign_only", tag="t", **kw):
        summary = runner.run_episode(scenario, policy, True, steps=steps, out_dir=str(self.tmp_path), run_tag=tag, **kw)
        with open(summary["step_csv"], encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        return summary, rows, read_log(str(self.tmp_path / f"decisions_{tag}.jsonl"))


@pytest.fixture
def slab(monkeypatch, tmp_path):
    return ShieldLab(monkeypatch, tmp_path)


def test_shield_run_no_longer_raises_and_logs_one_decision_per_step(slab):
    summary, rows, log = slab.run_shield("no_defense", steps=2)
    assert len(rows) == 2 and len(log) == 2
    assert [r["step"] for r in log] == [1, 2] and all(r["proposal_id"] == 0 for r in log)
    assert summary["shield_verdicts"]["ALLOW"] == 2 and slab.enforced == []


def test_allowed_rate_limit_is_executed_through_the_adapter_at_60s(slab):
    slab.per_ip = HTTP_FLOOD
    summary, rows, log = slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    assert slab.enforced == [{"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150, "burst": 10}]
    (rec,) = log
    assert (rec["proposal_id"], rec["final_id"], rec["executed_id"], rec["decision"]) == (7, 7, 7, "ALLOW")
    assert rec["execution_status"] == "success"
    assert rows[0]["shield_verdict"] == "ALLOW" and rows[0]["final_action"] == "rate_limit"
    assert rows[0]["proposed_ttl"] == "60" and rows[0]["final_ttl"] == "60"       # policy và catalog cùng 60s
    assert summary["time_to_mitigate_s"] is not None                                           # có mitigation đầu tiên


def test_subnet_block_is_substituted_to_the_same_slot_host(slab):
    slab.per_ip = SEVERE
    _, rows, log = slab.run_shield("ppo_mock", scenario="http_flood", attack_start_step=1)
    (rec,) = log
    assert (rec["proposal_id"], rec["final_id"], rec["decision"]) == (15, 8, "SUBSTITUTE")
    assert "RC-201" in rec["reason_codes"]
    assert slab.enforced == [{"action": "block_ip", "target": A1, "ttl": 60}]      # /32 của A1, không phải /24
    assert rows[0]["shield_verdict"] == "SUBSTITUTE" and rows[0]["final_target"] == A1


def test_repeat_block_while_rule_active_is_denied_and_not_sent(slab):
    slab.per_ip = SEVERE
    slab.registry = {A1: {"action": "block_subnet", "target": A1}}   # mock chỉ thôi đề xuất khi thấy block_ip; block_subnet vẫn đề xuất lại
    slab.nft_rules = [{"rule": {"family": "inet", "table": "saferl_defense", "chain": "forward", "handle": 5,
                                "comment": f"saferl:block_ip:{A1}:ttl=60",
                                "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": A1}},
                                         {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "10.10.2.10"}},
                                         {"drop": None}]}}]
    _, rows, log = slab.run_shield("ppo_mock", scenario="http_flood", attack_start_step=1)
    (rec,) = log
    assert (rec["decision"], rec["final_id"], rec["executed_id"]) == ("DENY", 0, 0)
    assert "RC-302" in rec["reason_codes"] and slab.enforced == []


def test_unreadable_gateway_state_denies_and_stays_fail_closed(slab):
    slab.per_ip = HTTP_FLOOD
    slab.state_error = RuntimeError("curl timeout")
    # gw.state() của vòng lặp cũng dùng nguồn này nên lỗi dừng episode: ép riêng adapter để thử đường fail-closed
    calls = {"n": 0}
    real_state = slab.state

    def flaky():
        calls["n"] += 1
        if calls["n"] <= 2:                         # lần 1: checker chụp sau reset; lần 2: vòng lặp của controller
            return {"active_rules": {}}
        return real_state()                          # lần 3: adapter (lần sau đó của checker tự chịu lỗi, registry=None)
    slab.state = flaky
    _, _, log = slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    (rec,) = log
    assert (rec["decision"], rec["reason_codes"], rec["executed_id"]) == ("DENY", ["RC-402"], 0)
    assert rec["label"]["registry_ok"] is False and slab.enforced == []


def test_proposal_that_cannot_be_mapped_is_denied_not_guessed(slab, monkeypatch):
    slab.per_ip = {"10.10.1.99": {"http_pps": 40.0, "http_conns": 20}}             # IP không thuộc slot nào
    _, _, log = slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    (rec,) = log
    assert (rec["decision"], rec["reason_codes"], rec["proposal_id"]) == ("DENY", ["RC-901"], None)
    assert slab.enforced == []


def test_gateway_refusal_is_logged_failed_and_episode_continues(slab):
    slab.per_ip = HTTP_FLOOD
    slab.enforce = lambda **kw: {"ok": False, "error": "nft lỗi"}
    summary, rows, log = slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    (rec,) = log
    assert rec["execution_status"] == "failed" and rec["executed_id"] is None
    assert rows[0]["final_action"] == "rate_limit" and summary["time_to_mitigate_s"] is None   # không có mitigation thật


def test_decision_log_is_valid_and_rerun_overwrites_it(slab):
    slab.per_ip = HTTP_FLOOD
    slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    slab.run_shield("static_rules", scenario="http_flood", attack_start_step=1)
    path = str(slab.tmp_path / "decisions_t.jsonl")
    assert len(read_log(path)) == 1
    assert validate_file(path)["errors"] == []


def test_without_shield_nothing_goes_through_the_adapter(slab):
    slab.per_ip = HTTP_FLOOD
    runner.run_episode("http_flood", "static_rules", False, steps=1, attack_start_step=1,
                       out_dir=str(slab.tmp_path), run_tag="n")
    assert slab.enforced == [{"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150}]
    assert not (slab.tmp_path / "decisions_n.jsonl").exists()


class FakeClock:
    """Thay time.perf_counter: Lab đã vô hiệu time.sleep nên chỉ đồng hồ giả mới cho thời gian xác định."""

    def __init__(self, monkeypatch):
        self.now = 1000.0
        monkeypatch.setattr(runner.time, "perf_counter", lambda: self.now)


TELEMETRY_S, SNAPSHOT_S = 0.03, 0.2


def _slow_gateway(slab, monkeypatch):
    clock = FakeClock(monkeypatch)
    real_telemetry, real_snapshot = slab.telemetry, slab.nft_snapshot

    def telemetry():
        clock.now += TELEMETRY_S
        return real_telemetry()

    def snapshot(container):
        clock.now += SNAPSHOT_S
        return real_snapshot(container)

    slab.telemetry = telemetry
    monkeypatch.setattr(enforcement_adapter, "nft_snapshot", snapshot)


def test_shield_rows_report_snapshot_ms_and_work_ms_on_every_step_even_no_op(slab, monkeypatch):
    _slow_gateway(slab, monkeypatch)
    _, rows, _ = slab.run_shield("no_defense", steps=2)
    assert [r["final_action"] for r in rows] == ["no_op", "no_op"]
    for r in rows:
        assert float(r["snapshot_ms"]) == pytest.approx(SNAPSHOT_S * 1000, abs=1)
        assert float(r["work_ms"]) == pytest.approx((TELEMETRY_S + SNAPSHOT_S) * 1000, abs=1)   # telemetry + snapshot


def test_without_shield_snapshot_ms_is_zero_and_work_ms_still_measured(slab, monkeypatch):
    _slow_gateway(slab, monkeypatch)
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="w")
    with open(summary["step_csv"], encoding="utf-8", newline="") as f:
        (row,) = csv.DictReader(f)
    assert float(row["snapshot_ms"]) == 0.0
    assert float(row["work_ms"]) == pytest.approx(TELEMETRY_S * 1000, abs=1)


# ---------- controller_mode="container": vòng quyết định chạy ở tiến trình controller, host chỉ điều phối ----------

class ContainerStub:
    """Thay RemoteController: chạy EpisodeController trong cùng tiến trình trên gateway giả, ghi lại cách host dùng."""

    def __init__(self, slab):
        self.slab, self.built, self.steps, self.closed = slab, None, [], 0

    def factory(self, **kw):
        from controller.agent import EpisodeController
        self.built = kw
        inner = EpisodeController(self.slab, policy_name=kw["policy_name"], use_shield=kw["use_shield"],
                                  rate_limit_pps=kw["rate_limit_pps"], policy_ttl=kw.get("policy_ttl"))
        stub = self

        class Remote:
            policy_version = inner.policy_version
            action_names = inner.action_names

            def step(self, step, probe, attack_active):
                stub.steps.append((step, probe, attack_active))
                return inner.step(step, probe, attack_active)

            def close(self):
                stub.closed += 1
                inner.close()
        return Remote()


def test_container_mode_delegates_every_step_and_host_writes_the_decision_log(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)
    slab.per_ip = HTTP_FLOOD
    summary = runner.run_episode("http_flood", "static_rules", True, steps=2, attack_start_step=1,
                                 out_dir=str(slab.tmp_path), run_tag="c", controller_mode="container")
    assert stub.built["policy_name"] == "static_rules" and stub.built["use_shield"] is True
    assert [s[0] for s in stub.steps] == [1, 2] and stub.steps[0][1]["health_ok"] == 1 and stub.steps[0][2] is True
    assert stub.closed == 1
    log = read_log(str(slab.tmp_path / "decisions_c.jsonl"))
    assert [r["step"] for r in log] == [1, 2] and log[0]["decision"] == "ALLOW" and log[0]["executed_id"] == 7
    assert validate_file(str(slab.tmp_path / "decisions_c.jsonl"))["errors"] == []
    assert summary["time_to_mitigate_s"] is not None and summary["shield_verdicts"]["ALLOW"] == 2
    cmd = {"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150, "burst": 10}
    assert slab.enforced == [cmd, cmd]               # gateway giả không ghi rule vào registry nên bước 2 lặp lệnh


def test_container_mode_without_shield_writes_no_decision_log(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)
    runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="n2",
                       controller_mode="container")
    assert stub.built["use_shield"] is False and not (slab.tmp_path / "decisions_n2.jsonl").exists()


def test_container_mode_closes_the_controller_when_a_step_fails(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)
    slab.telemetry_fails_at = 3                      # lần 1-2 là mồi baseline của runner, lần 3 là bước đầu của controller
    with pytest.raises(RuntimeError, match="telemetry"):
        runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="f",
                           controller_mode="container")
    assert stub.closed == 1


def test_container_mode_closes_the_controller_when_reset_fails(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)

    def broken(gw):
        raise RuntimeError("reset: socket còn mở")
    monkeypatch.setattr(runner, "reset_lab", broken)
    with pytest.raises(RuntimeError, match="socket"):
        runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="r",
                           controller_mode="container")
    assert stub.closed == 1 and "traffic" not in slab.events


def test_container_mode_closes_the_controller_when_the_telemetry_baseline_fails(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)
    slab.telemetry_fails_at = 1                      # lần 1 là mồi baseline ngay sau reset
    with pytest.raises(RuntimeError, match="telemetry"):
        runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="t1",
                           controller_mode="container")
    assert stub.closed == 1 and "traffic" not in slab.events


def test_container_mode_closes_the_controller_when_the_decision_log_cannot_be_opened(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)

    def broken(*a, **kw):
        raise OSError("không mở được log")
    monkeypatch.setattr(runner, "DecisionLogger", broken)
    with pytest.raises(OSError, match="log"):
        runner.run_episode("benign_only", "no_defense", True, steps=1, out_dir=str(slab.tmp_path), run_tag="l",
                           controller_mode="container")
    assert stub.closed == 1 and "traffic" not in slab.events


def test_container_mode_closes_the_controller_when_locust_cannot_start(slab, monkeypatch):
    stub = ContainerStub(slab)
    monkeypatch.setattr(runner, "RemoteController", stub.factory)
    fake_popen = runner.subprocess.Popen

    def popen(args, **kw):
        if "locust" in args:
            raise OSError("docker không chạy được")
        return fake_popen(args, **kw)
    monkeypatch.setattr(runner.subprocess, "Popen", popen)
    with pytest.raises(OSError, match="docker"):
        runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), run_tag="lo",
                           controller_mode="container")
    assert stub.closed == 1 and slab.rollbacks == 1


def test_unknown_controller_mode_is_rejected_before_touching_the_lab(slab):
    with pytest.raises(ValueError, match="controller_mode"):
        runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(slab.tmp_path), controller_mode="x")
    assert "reset" not in slab.events


@pytest.mark.parametrize("shield", [True, False])
def test_step_csv_has_gateway_and_wall_enforce_times_in_both_modes(slab, shield):
    slab.per_ip = HTTP_FLOOD
    summary = runner.run_episode("http_flood", "static_rules", shield, steps=1, out_dir=str(slab.tmp_path),
                                 run_tag="e", attack_start_step=1)
    with open(summary["step_csv"], encoding="utf-8", newline="") as f:
        (row,) = csv.DictReader(f)
    assert row["enforce_ms"] == "1.0"                              # số gateway báo (giả gateway trả 1.0)
    assert float(row["enforce_wall_ms"]) >= 0.0 and row["enforce_wall_ms"] != "1.0"
