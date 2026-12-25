"""lab/runner.py: health phải lấy từ prober phía client (SPEC §4), không lấy từ gateway. Không cần Docker."""

import csv
import json
import subprocess

import pytest

from lab import runner


class Proc:
    def __init__(self, lab, kind):
        self.lab, self.kind = lab, kind
        self.killed = False
        # attack lỗi (nft, sendto, nmap...) thường thoát gần như ngay, nên poll() thấy được luôn,
        # không phải chờ tới wait() ở cleanup như tiến trình chạy bình thường.
        self.returncode = lab.attack_exit if kind == "attack" and lab.attack_exit else None

    def communicate(self, timeout=None):
        if self.kind == "probe":
            self.lab.events.append("probe_read")
            self.returncode = self.lab.probe_exit
            out = "" if self.lab.probe_exit else json.dumps(self.lab.probe_answer) + "\n"
            return out, "Error: No such container: saferl_prober" if self.lab.probe_exit else ""
        if self.returncode is None:
            self.returncode = {"attack": self.lab.attack_exit, "locust": self.lab.locust_exit}.get(self.kind, 0)
        tail = f"[ATTACK] lỗi mã {self.returncode}" if self.kind == "attack" and self.returncode else ""
        return tail, ""

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = {"attack": self.lab.attack_exit, "locust": self.lab.locust_exit}.get(self.kind, 0)
        return self.returncode

    def kill(self):
        self.returncode = -9
        self.killed = True


class Lab:
    def __init__(self, monkeypatch, tmp_path):
        self.tmp_path = tmp_path
        self.events, self.commands = [], []
        self.probe_answer = {"ok": True, "ms": 10.0}
        self.probe_exit = 0
        self.attack_exit = 0
        self.locust_exit = 0
        self.post_drop = None
        self.per_ip = {}
        self.procs = []
        self.rollbacks = 0
        self.rollback_result = {"ok": True}
        self.telemetry_calls = 0
        self.telemetry_fails_at = None
        monkeypatch.setattr(runner, "GatewayClient", lambda: self)
        monkeypatch.setattr(runner, "reset_lab", lambda gw: self.events.append("reset"))
        monkeypatch.setattr(runner, "stop_traffic", lambda: self.events.append("stop_traffic"))
        monkeypatch.setattr(runner, "LOCUST_OUT_HOST_DIR", str(tmp_path / "locust"))
        monkeypatch.setattr(runner.subprocess, "Popen", self.popen)
        monkeypatch.setattr(runner.time, "sleep", lambda s: self.events.append("sleep"))

    def popen(self, args, **kw):
        self.commands.append(list(args))
        if "saferl_prober" in args:
            kind = "probe"
        elif any("attack_runner.py" in a for a in args):
            kind = "attack"
        else:
            kind = "locust"
        self.events.append({"probe": "probe_start", "attack": "attack_start", "locust": "traffic"}[kind])
        proc = Proc(self, kind)
        self.procs.append(proc)
        return proc

    # giả gateway: probe của gateway luôn bảo web khỏe vì nó không đi qua luật chặn
    def rollback(self):
        self.rollbacks += 1
        if isinstance(self.rollback_result, Exception):
            raise self.rollback_result
        return self.rollback_result

    def state(self):
        return {"active_rules": {}}

    def telemetry(self):
        self.events.append("telemetry")
        self.telemetry_calls += 1
        if self.telemetry_calls == self.telemetry_fails_at:
            raise RuntimeError("gateway GET /telemetry lỗi: timeout")
        return {
            "timestamp": 1.0, "collect_ms": 1.0,
            "nft": {"total_pps": 0.0, "syn_pps": 0.0, "http_pps": 0.0},
            "conntrack": {"total": 0, "syn_half_open": 0, "per_ip": self.per_ip},
            "web": {"health_ok": 1, "health_latency_ms": 1.0, "rps_10s": 0.0},
            **({"post_drop": self.post_drop} if self.post_drop else {}),
        }

    def run(self):
        summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(self.tmp_path))
        with open(summary["step_csv"], encoding="utf-8", newline="") as f:
            (row,) = csv.DictReader(f)
        return row


@pytest.fixture
def lab(monkeypatch, tmp_path):
    return Lab(monkeypatch, tmp_path)


def test_health_comes_from_the_client_side_prober(lab):
    lab.probe_answer = {"ok": False, "ms": 4001.0}  # người dùng không vào được, gateway vẫn bảo khỏe
    row = lab.run()
    assert (row["health_ok"], row["health_latency_ms"]) == ("0", "4001.0")
    assert float(row["reward"]) < 0


def test_healthy_client_probe_keeps_the_positive_reward(lab):
    row = lab.run()
    assert (row["health_ok"], row["health_latency_ms"], row["reward"]) == ("1", "10.0", "1.0")


def test_answer_slower_than_the_agreed_limit_is_not_healthy(lab):
    lab.probe_answer = {"ok": True, "ms": 4500.0}
    assert lab.run()["health_ok"] == "0"


def test_probe_runs_in_the_prober_container_against_the_web(lab):
    lab.run()
    probe = next(c for c in lab.commands if "saferl_prober" in c)
    assert probe[:3] == ["docker", "exec", "saferl_prober"]
    assert "http://10.10.2.10/health" in probe


def test_broken_prober_stops_the_episode_before_any_traffic(lab):
    lab.probe_exit = 1
    with pytest.raises(RuntimeError, match="No such container"):
        lab.run()
    assert "traffic" not in lab.events


def test_probe_is_started_before_waiting_so_it_does_not_stretch_the_step(lab):
    lab.run()
    step = lab.events[lab.events.index("traffic"):]
    start = step.index("probe_start")
    decide = step.index("probe_read")
    assert "sleep" in step[start:decide]  # phần chờ của bước nằm giữa lúc bắn và lúc đọc


# ---- attack lỗi giữa chừng không được âm thầm tính như số liệu tấn công thật (code review) ----

def test_failed_attack_is_not_silently_treated_as_valid_attack_data(lab):
    lab.attack_exit = 1
    summary = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is False
    assert summary["attack_exit_code"] == 1


def test_successful_attack_keeps_the_episode_valid(lab):
    summary = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is True
    assert summary["attack_exit_code"] == 0


def test_benign_only_has_no_attack_to_fail(lab):
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is True
    assert summary["attack_exit_code"] is None


# ---- chọn attacker chạy traffic tấn công (nhiệm vụ 2, 2026-12-25 đêm): mặc định attacker1 không đổi ----

def attack_commands(lab):
    return [c for c in lab.commands if any("attack_runner.py" in a for a in c)]


def test_default_attacker_is_still_attacker1_when_nothing_is_specified(lab):
    runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path))
    cmds = attack_commands(lab)
    assert len(cmds) == 1
    assert cmds[0][:3] == ["docker", "exec", "saferl_attacker1"]


def test_can_run_the_attack_from_attacker2_instead(lab):
    runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                        out_dir=str(lab.tmp_path), attackers=("attacker2",))
    cmds = attack_commands(lab)
    assert len(cmds) == 1
    assert cmds[0][:3] == ["docker", "exec", "saferl_attacker2"]


def test_can_run_the_attack_from_both_attackers_at_once(lab):
    runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                        out_dir=str(lab.tmp_path), attackers=("attacker1", "attacker2"))
    cmds = attack_commands(lab)
    containers = {c[2] for c in cmds}
    assert containers == {"saferl_attacker1", "saferl_attacker2"}
    assert len(cmds) == 2


def test_episode_is_invalid_if_either_attacker_fails(lab):
    lab.attack_exit = 1
    summary = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                                  out_dir=str(lab.tmp_path), attackers=("attacker1", "attacker2"))
    assert summary["valid"] is False


# ---- reset giữa episode (SPEC §9: reset rule, conntrack, web, counter) ----

def test_episode_resets_the_lab_once_before_any_traffic_and_before_the_telemetry_baseline(lab):
    lab.run()
    assert lab.events.count("reset") == 1
    assert lab.events.index("reset") < lab.events.index("traffic")
    assert lab.events.index("reset") < lab.events.index("telemetry")


def test_reset_comes_after_the_prober_check_so_a_broken_prober_stops_before_the_web_restart(lab):
    lab.run()
    assert lab.events.index("probe_read") < lab.events.index("reset")
    lab.events.clear()
    lab.probe_exit = 1
    with pytest.raises(RuntimeError):
        lab.run()
    assert "reset" not in lab.events


def test_failed_reset_stops_the_episode_before_any_traffic(lab, monkeypatch):
    def broken(gw):
        raise RuntimeError("web không lên lại")

    monkeypatch.setattr(runner, "reset_lab", broken)
    with pytest.raises(RuntimeError, match="web không lên lại"):
        lab.run()
    assert "traffic" not in lab.events


def test_step_csv_records_the_attacker_traffic_that_passed_the_drop_rules(lab):
    lab.post_drop = {"per_ip": {"10.10.1.21": {"tot_pps": 12.5, "http_pps": 10.0, "scan_pps": 0.0}}}
    row = lab.run()
    assert (row["attacker1_post_tot_pps"], row["attacker1_post_http_pps"], row["attacker1_post_scan_pps"]) == ("12.5", "10.0", "0.0")


def test_shield_request_fails_before_the_lab_is_reset(lab):
    with pytest.raises(NotImplementedError):
        runner.run_episode("benign_only", "no_defense", True, steps=1, out_dir=str(lab.tmp_path))
    assert "reset" not in lab.events and "traffic" not in lab.events


# ---- lỗi giữa episode không được để traffic và luật chạy tiếp ----

def test_error_mid_episode_stops_all_traffic_and_rolls_the_rules_back(lab):
    lab.telemetry_fails_at = 3   # lần 1-2 là mốc baseline, lần 3 là bước 1
    with pytest.raises(RuntimeError, match="timeout"):
        runner.run_episode("syn_flood", "no_defense", False, steps=2, attack_start_step=1, out_dir=str(lab.tmp_path))
    running = [p for p in lab.procs if p.kind in ("locust", "attack")]
    assert {p.kind for p in running} == {"locust", "attack"}
    assert all(p.killed for p in running)
    assert "stop_traffic" in lab.events    # kill `docker exec` ở host không dừng được tiến trình trong container
    assert lab.rollbacks == 1


def test_error_while_the_rollback_itself_fails_still_raises_the_original_error(lab):
    lab.telemetry_fails_at = 3
    lab.rollback_result = RuntimeError("rollback chết")
    with pytest.raises(RuntimeError, match="timeout"):
        runner.run_episode("syn_flood", "no_defense", False, steps=2, attack_start_step=1, out_dir=str(lab.tmp_path))


# ---- cột log theo từng attacker, không cố định attacker1 ----

def test_step_csv_has_the_same_columns_for_attacker2(lab):
    lab.per_ip = {"10.10.1.22": {"unique_dports": 4, "syn_conns": 7, "http_conns": 2}}
    lab.post_drop = {"per_ip": {"10.10.1.22": {"tot_pps": 3.0, "http_pps": 2.0, "scan_pps": 1.0}}}
    row = lab.run()
    assert (row["attacker2_dports"], row["attacker2_syn_conns"], row["attacker2_http_conns"]) == ("4", "7", "2")
    assert (row["attacker2_post_tot_pps"], row["attacker2_post_http_pps"], row["attacker2_post_scan_pps"]) == ("3.0", "2.0", "1.0")
    assert row["attacker1_syn_conns"] == "0"


def test_reward_treats_both_benign_hosts_as_collateral():
    from policies.policies import ActionProposal
    tel = {"web": {"health_ok": 1, "health_latency_ms": 1.0}, "nft": {}}
    for ip in ("10.10.1.11", "10.10.1.12"):
        assert runner.compute_reward(tel, ActionProposal("block_ip", ip), "BYPASS", True) == 1.0 - 6.0 - 0.0


# ---- attack không bao giờ khởi động thì không phải số liệu hợp lệ ----

@pytest.mark.parametrize("start", [0, -1, 4])
def test_attack_that_could_never_start_is_rejected_before_the_lab_is_touched(lab, start):
    with pytest.raises(ValueError, match="attack-start-step"):
        runner.run_episode("syn_flood", "no_defense", False, steps=3, attack_start_step=start, out_dir=str(lab.tmp_path))
    assert "reset" not in lab.events and "traffic" not in lab.events


def test_benign_only_ignores_the_attack_start_step(lab):
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, attack_start_step=9, out_dir=str(lab.tmp_path))
    assert summary["valid"] is True


# ---- rollback cuối episode phải được kiểm ----

def test_failed_final_rollback_marks_the_episode_invalid(lab):
    lab.rollback_result = {"ok": False, "error": "nft timeout"}
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is False
    assert summary["final_rollback_ok"] is False


def test_final_rollback_that_raises_is_reported_not_lost(lab):
    lab.rollback_result = RuntimeError("gateway POST /rollback lỗi")
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is False and summary["final_rollback_ok"] is False


def test_clean_final_rollback_keeps_the_episode_valid(lab):
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert summary["valid"] is True and summary["final_rollback_ok"] is True
