"""lab/runner.py: health phải lấy từ prober phía client (SPEC §4), không lấy từ gateway. Không cần Docker."""

import csv
import json
import subprocess

import pytest

from lab import runner
from shield.config import PolicyError
from tests.telemetry_fixture import full_per_ip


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
        self.enforced = []
        self.rollbacks = 0
        self.rollback_result = {"ok": True}
        self.telemetry_calls = 0
        self.telemetry_fails_at = None
        monkeypatch.setattr(runner, "GatewayClient", lambda: self)
        monkeypatch.setattr(runner, "reset_lab", lambda gw: self.events.append("reset"))
        monkeypatch.setattr(runner, "current_commit", lambda: "test-commit")     # không gọi git qua Popen giả
        monkeypatch.setattr(runner, "stop_traffic", lambda: self.events.append("stop_traffic"))
        monkeypatch.setattr(runner, "LOCUST_OUT_HOST_DIR", str(tmp_path / "locust"))
        monkeypatch.setattr(runner.subprocess, "Popen", self.popen)
        monkeypatch.setattr(runner.time, "sleep", lambda s: self.events.append("sleep"))
        self.nft_rules = []          # rule drop trong chain forward, dạng `nft -j`; test đổi theo từng lần chụp
        self.snapshot_calls = 0
        self.snapshot_error_at = None
        self.snapshot_hook = None    # hàm (số lần chụp) -> None, để test đổi nft_rules theo thời điểm
        monkeypatch.setattr(runner, "nft_snapshot", self.host_snapshot)
        self.web_requests = {}  # IP -> số request tới web (access log); giả để test không gọi `docker logs`
        self.web_requests_error = None
        monkeypatch.setattr(runner, "read_web_requests", self.read_web_requests, raising=False)

    def host_snapshot(self, container="saferl_gateway"):
        """Giả `lab.nft_snapshot.snapshot` mà runner gọi: mỗi lần chụp cách lần trước 5s (đồng hồ giả, để kiểm SC3 mà không chờ thật)."""
        self.snapshot_calls += 1
        self.events.append("nft_snapshot")
        if self.snapshot_calls == self.snapshot_error_at:
            raise RuntimeError("không đọc được ruleset: docker lỗi")
        if self.snapshot_hook:
            self.snapshot_hook(self.snapshot_calls)
        chain = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                           "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}
        return {"t": 1000.0 + 5.0 * (self.snapshot_calls - 1), "nft": {"nftables": [chain, *self.nft_rules]}}

    def read_web_requests(self, since):
        self.events.append("web_log_read")
        if self.web_requests_error:
            raise RuntimeError(self.web_requests_error)
        return dict(self.web_requests)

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

    def enforce(self, **kw):
        self.enforced.append(kw)
        return {"ok": True, "action": kw["action"], "enforce_ms": 1.0}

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
            "nft": {"ok": True, "total_pps": 0.0, "syn_pps": 0.0, "http_pps": 0.0},
            "conntrack": {"total": 0, "syn_half_open": 0, "per_ip": full_per_ip(self.per_ip)},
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


def test_summary_records_the_time_of_each_reset_step(lab, monkeypatch):
    steps = {"sockets_quiet": 12.01, "web_restart": 3.4, "total": 17.8}
    monkeypatch.setattr(runner, "reset_lab", lambda gw: steps)
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert summary["reset_s"] == steps
    saved = json.load(open(lab.tmp_path / "summary_benign_only_no_defense.json", encoding="utf-8"))
    assert saved["reset_s"] == steps


def test_step_csv_records_the_attacker_traffic_that_passed_the_drop_rules(lab):
    lab.post_drop = {"per_ip": {"10.10.1.21": {"tot_pps": 12.5, "http_pps": 10.0, "scan_pps": 0.0}}}
    row = lab.run()
    assert (row["attacker1_post_tot_pps"], row["attacker1_post_http_pps"], row["attacker1_post_scan_pps"]) == ("12.5", "10.0", "0.0")


def test_broken_shield_policy_stops_before_the_lab_is_reset(lab, monkeypatch):
    monkeypatch.setattr(runner, "SHIELD_POLICY_PATH", str(lab.tmp_path / "khong_co.yaml"))
    with pytest.raises(PolicyError):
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


# ---- tham số cho phép đo: mức tấn công và mức rate-limit (không đổi mặc định) ----

def attack_cmd_of(lab, scenario, **kw):
    runner.run_episode(scenario, "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path), **kw)
    return attack_commands(lab)[-1]


def arg_after(cmd, flag):
    return cmd[cmd.index(flag) + 1]


def test_syn_flood_level_is_the_packet_rate(lab):
    assert arg_after(attack_cmd_of(lab, "syn_flood", attack_level="2000"), "--rate") == "2000"


def test_http_flood_level_is_the_number_of_threads(lab):
    assert arg_after(attack_cmd_of(lab, "http_flood", attack_level="200"), "--concurrency") == "200"


def test_port_scan_level_is_the_port_range(lab):
    assert arg_after(attack_cmd_of(lab, "port_scan", attack_level="1-5000"), "--ports") == "1-5000"


def test_without_a_level_the_old_defaults_stay(lab):
    cmds = [attack_cmd_of(lab, s) for s in ("syn_flood", "http_flood", "port_scan")]
    assert [arg_after(cmds[0], "--rate"), arg_after(cmds[1], "--concurrency"), arg_after(cmds[2], "--ports")] == ["50", "25", "1-1000"]


def test_summary_records_the_level_and_the_rate_limit_it_ran_with(lab):
    summary = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                                 out_dir=str(lab.tmp_path), attack_level="500", rate_limit_pps=50)
    assert (summary["attack_level"], summary["rate_limit_pps"]) == ("500", 50)


def test_summary_rate_limit_defaults_to_the_shared_config_value(lab):
    assert lab.run() is not None
    assert runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))["rate_limit_pps"] == 150


def test_static_policy_enforces_the_rate_limit_it_was_given(lab):
    lab.per_ip = {"10.10.1.21": {"http_conns": 20, "http_pps": 50.0}}
    runner.run_episode("benign_only", "static_rules", False, steps=1, out_dir=str(lab.tmp_path), rate_limit_pps=50)
    assert [(e["action"], e["rate"]) for e in lab.enforced] == [("rate_limit", 50)]


def test_static_policy_uses_the_shared_rate_by_default(lab):
    lab.per_ip = {"10.10.1.21": {"http_conns": 20, "http_pps": 50.0}}
    runner.run_episode("benign_only", "static_rules", False, steps=1, out_dir=str(lab.tmp_path))
    assert lab.enforced[0]["rate"] == 150


def test_step_csv_records_the_attacker_rate_before_the_drop_rules(lab):
    lab.per_ip = {"10.10.1.21": {"tot_pps": 1800.0}, "10.10.1.22": {"tot_pps": 7.5}}
    row = lab.run()
    assert (row["attacker1_tot_pps"], row["attacker2_tot_pps"]) == ("1800.0", "7.5")


# ---- CSV ghi chỉ số của cả 4 host (để tính ngưỡng offline từ episode no_defense) ----

def test_step_csv_has_the_per_host_rates_the_static_policy_decides_on(lab):
    lab.per_ip = {"10.10.1.11": {"unique_dports": 1, "syn_conns": 2, "http_conns": 3, "tot_pps": 15.0,
                                 "syn_pps": 1.5, "http_pps": 14.0, "scan_pps": 0.0},
                  "10.10.1.21": {"syn_pps": 238.4, "http_pps": 0.0, "scan_pps": 9.0}}
    row = lab.run()
    assert (row["benign1_dports"], row["benign1_syn_conns"], row["benign1_http_conns"]) == ("1", "2", "3")
    assert (row["benign1_tot_pps"], row["benign1_syn_pps"], row["benign1_http_pps"], row["benign1_scan_pps"]) == ("15.0", "1.5", "14.0", "0.0")
    assert (row["attacker1_syn_pps"], row["attacker1_scan_pps"]) == ("238.4", "9.0")
    assert row["benign2_http_pps"] == "0.0" and row["attacker2_syn_pps"] == "0.0"


def test_step_csv_has_post_drop_columns_for_benign_hosts_too(lab):
    lab.post_drop = {"per_ip": {"10.10.1.12": {"tot_pps": 3.0, "http_pps": 2.0, "scan_pps": 0.0}}}
    row = lab.run()
    assert (row["benign2_post_tot_pps"], row["benign2_post_http_pps"]) == ("3.0", "2.0")


def test_out_dir_can_be_chosen_from_the_command_line(lab, monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "run_episode", lambda **kw: seen.update(kw))
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "benign_only", "--policy", "no_defense", "--out-dir", "X:/out",
                                     "--skip-preflight"])
    runner.main()
    assert seen["out_dir"] == "X:/out"


# ---- #59: scenario_seed chẵn dùng attacker1 (S2), lẻ dùng attacker2 (S3); --attackers rõ ràng thì thắng ----

def attackers_from_cli(monkeypatch, *extra):
    seen = {}
    monkeypatch.setattr(runner, "run_episode", lambda **kw: seen.update(kw))
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "http_flood", "--policy", "no_defense",
                                     "--skip-preflight", *extra])
    runner.main()
    return seen["attackers"]


@pytest.mark.parametrize("seed,expected", [(0, "attacker1"), (1, "attacker2"), (20000, "attacker1"),
                                           (20001, "attacker2"), (20002, "attacker1"), (30001, "attacker2")])
def test_scenario_seed_parity_picks_the_attacker(lab, monkeypatch, seed, expected):
    assert attackers_from_cli(monkeypatch, "--scenario-seed", str(seed)) == (expected,)


def test_without_seed_and_without_attackers_the_attacker_is_still_attacker1(lab, monkeypatch):
    assert attackers_from_cli(monkeypatch) == ("attacker1",)


def test_explicit_attackers_win_over_the_seed_rule(lab, monkeypatch):
    assert attackers_from_cli(monkeypatch, "--scenario-seed", "20001", "--attackers", "attacker1") == ("attacker1",)
    assert attackers_from_cli(monkeypatch, "--scenario-seed", "20000", "--attackers", "attacker2") == ("attacker2",)


def test_two_attackers_group_ignores_the_seed_rule(lab, monkeypatch):
    for seed in ("20000", "20001"):
        assert attackers_from_cli(monkeypatch, "--scenario-seed", seed,
                                  "--attackers", "attacker1,attacker2") == ("attacker1", "attacker2")


def test_the_seed_is_still_passed_on_to_the_episode(lab, monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "run_episode", lambda **kw: seen.update(kw))
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "http_flood", "--policy", "no_defense",
                                     "--skip-preflight", "--scenario-seed", "20001"])
    runner.main()
    assert seen["scenario_seed"] == 20001 and seen["attackers"] == ("attacker2",)


def test_unknown_attacker_is_still_rejected(lab, monkeypatch):
    monkeypatch.setattr(runner, "run_episode", lambda **kw: None)
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "http_flood", "--policy", "no_defense",
                                     "--skip-preflight", "--attackers", "attacker3"])
    with pytest.raises(SystemExit) as exc:
        runner.main()
    assert exc.value.code == 2


def test_preflight_failure_stops_the_episode_before_any_traffic(lab, monkeypatch, capsys):
    ran = []
    monkeypatch.setattr(runner, "run_episode", lambda **kw: ran.append(kw))

    def broken(**kw):
        raise runner.preflight.PreflightError("gateway không forward")
    monkeypatch.setattr(runner.preflight, "ensure_forwarding", broken)
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "benign_only", "--policy", "no_defense"])
    with pytest.raises(SystemExit) as exc:
        runner.main()
    assert exc.value.code == 2 and not ran and "gateway không forward" in capsys.readouterr().err


def test_preflight_only_checks_and_never_changes_host_settings(lab, monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "run_episode", lambda **kw: None)
    monkeypatch.setattr(runner.preflight, "ensure_forwarding", lambda **kw: seen.update(kw))
    monkeypatch.setattr("sys.argv", ["runner", "--scenario", "benign_only", "--policy", "no_defense"])
    runner.main()
    assert seen["fix"] is False


# ---- SPEC §12: attack mitigation HTTP flood đếm request từ IP attacker trong web access log ----

LOG = """\
2026-12-25 11:00:01,100 10.10.1.21 GET /search -> 200
2026-12-25 11:00:01,200 10.10.1.21 GET /search -> 200
2026-12-25 11:00:01,300 10.10.1.11 GET /items -> 200
2026-12-25 11:00:01,400 10.10.1.30 GET /health -> 200
2026-12-25 11:00:01,500 10.10.99.10 GET /metrics -> 200
2026-12-25 11:00:01,600 10.10.1.21 POST /login -> 401
INFO:     không phải dòng access log
"""


def test_access_log_counts_requests_per_source_ip_and_skips_health_and_metrics():
    assert runner.count_web_requests(LOG) == {"10.10.1.21": 3, "10.10.1.11": 1}


def test_access_log_without_requests_is_an_empty_count_not_an_error():
    assert runner.count_web_requests("") == {}


def test_summary_reports_requests_that_reached_the_web_per_host_and_for_the_attackers(lab):
    lab.web_requests = {"10.10.1.21": 900, "10.10.1.22": 50, "10.10.1.11": 230, "10.10.1.30": 7}
    s = runner.run_episode("http_flood", "no_defense", False, steps=1, attack_start_step=1,
                           out_dir=str(lab.tmp_path), attackers=("attacker1",))
    assert s["web_requests_by_host"] == {"benign1": 230, "benign2": 0, "attacker1": 900, "attacker2": 50}
    assert s["web_requests_attackers"] == 900  # chỉ attacker thực sự chạy trong episode này


def test_two_attackers_are_summed(lab):
    lab.web_requests = {"10.10.1.21": 900, "10.10.1.22": 50}
    s = runner.run_episode("http_flood", "no_defense", False, steps=1, attack_start_step=1,
                           out_dir=str(lab.tmp_path), attackers=("attacker1", "attacker2"))
    assert s["web_requests_attackers"] == 950


def test_unreadable_access_log_is_reported_as_missing_not_as_zero_requests(lab):
    lab.web_requests_error = "docker logs lỗi"
    s = runner.run_episode("http_flood", "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path))
    assert s["web_requests_by_host"] is None and s["web_requests_attackers"] is None
    assert "docker logs lỗi" in s["web_requests_error"]
    assert s["valid"] is True  # thiếu log không làm hỏng traffic đã đo, nhưng số mitigation theo request bị thiếu


# ---- scenario_seed (SPEC §8): ghi lại và truyền cho traffic có ngẫu nhiên ----

def locust_commands(lab):
    return [c for c in lab.commands if "locust" in c and "saferl_prober" not in c]


def test_scenario_seed_is_passed_to_locust_and_attack_and_recorded(lab):
    s = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                           out_dir=str(lab.tmp_path), scenario_seed=7)
    (loc,) = locust_commands(lab)
    assert "LOCUST_SEED=7" in loc
    (atk,) = attack_commands(lab)
    assert atk[atk.index("--seed") + 1] == "7"
    assert s["scenario_seed"] == 7


def test_without_a_seed_nothing_is_passed_and_none_is_recorded(lab):
    s = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1, out_dir=str(lab.tmp_path))
    assert not any("LOCUST_SEED" in a for c in locust_commands(lab) for a in c)
    assert "--seed" not in attack_commands(lab)[0]
    assert s["scenario_seed"] is None


# ---- tên container web phải là tên compose thật tạo ra (test giả không bắt được lỗi này) ----

def test_web_container_is_one_that_compose_really_creates():
    import os
    compose = open(os.path.join(runner.BASE_DIR, "docker-compose.yml"), encoding="utf-8").read()
    assert f"container_name: {runner.WEB_CONTAINER}\n" in compose


def test_access_log_is_read_with_docker_logs_since_the_episode_start(monkeypatch):
    calls = []

    class Done:
        returncode, stdout = 0, ""
        stderr = "2026-12-25 11:00:01,100 10.10.1.21 GET /search -> 200\n"  # logging.StreamHandler ghi ra stderr

    monkeypatch.setattr(runner.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or Done())
    assert runner.read_web_requests(1766000000.9) == {"10.10.1.21": 1}
    assert calls[0] == ["docker", "logs", "--since", "1766000000", runner.WEB_CONTAINER]


def test_docker_logs_failure_raises_instead_of_returning_zero_requests(monkeypatch):
    class Failed:
        returncode, stdout, stderr = 1, "", "Error: No such container"

    monkeypatch.setattr(runner.subprocess, "run", lambda cmd, **kw: Failed())
    with pytest.raises(RuntimeError, match="No such container"):
        runner.read_web_requests(0)


# ---- TTL của policy rate_limit_probe đổi được từ ngoài (đo ảnh hưởng của khoảng hở TTL) ----

def probe_episode(lab, **kw):
    lab.per_ip = {"10.10.1.21": {"http_pps": 500.0}}
    runner.run_episode("http_flood", "rate_limit_probe", False, steps=1, attack_start_step=1,
                       out_dir=str(lab.tmp_path), **kw)
    return lab.enforced[0]


def test_probe_policy_uses_catalog_ttl_60_by_default(lab):
    assert probe_episode(lab)["ttl"] == 60


def test_probe_policy_ttl_can_be_changed_for_one_episode(lab):
    assert probe_episode(lab, policy_ttl=30)["ttl"] == 30


def test_help_runs_when_stdout_encoding_is_cp1252():
    import os
    import sys
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, "-m", "lab.runner", "--help"], cwd=root, env=env,
                       capture_output=True)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")[-300:]
    assert "--rate-limit-pps" in r.stdout.decode("utf-8")
