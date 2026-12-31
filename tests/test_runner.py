"""lab/runner.py: health phải lấy từ prober phía client (SPEC §4), không lấy từ gateway. Không cần Docker."""

import csv
import json
import subprocess

import pytest
import yaml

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
        # nhãn SC4 của log không shield đọc ruleset qua adapter; không tính vào snapshot_calls của checker
        monkeypatch.setattr("lab.enforcement_adapter.nft_snapshot", lambda container="": {"t": 0.0, "nft": {"nftables": [
            {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                       "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}]}})
        # host -> [(t, ms, ok)] mà Locust giả ghi ra khi khởi động; mặc định cả hai host chạy bình thường
        self.benign_logs = {"benign1": [(1.0, 10.0, 1)], "benign2": [(1.0, 10.0, 1)]}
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
        if kind == "locust":
            self._write_request_log(args)
        proc = Proc(self, kind)
        self.procs.append(proc)
        return proc

    def _write_request_log(self, args):
        env = dict(a.split("=", 1) for a in args if "=" in a)
        host = next((a.removeprefix("saferl_") for a in args if a.startswith("saferl_benign")), None)
        if "LOCUST_REQUEST_LOG" not in env or host not in self.benign_logs:
            return
        path = self.tmp_path / "locust" / env["LOCUST_REQUEST_LOG"].rsplit("/", 1)[1]
        with open(path, "a") as f:          # locustfile cũng mở chế độ nối
            f.writelines(f"{ts:.3f},{ms:.1f},{ok}\n" for ts, ms, ok in self.benign_logs[host])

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


def test_a_healthy_client_probe_is_recorded(lab):
    row = lab.run()
    assert (row["health_ok"], row["health_latency_ms"]) == ("1", "10.0")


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


def test_without_a_level_http_flood_and_port_scan_keep_their_defaults(lab):
    cmds = [attack_cmd_of(lab, s) for s in ("http_flood", "port_scan")]
    assert [arg_after(cmds[0], "--concurrency"), arg_after(cmds[1], "--ports")] == ["25", "1-1000"]


def config_with_syn_rate(lab, monkeypatch, value):
    """Bản sao config/experiment.yaml với chosen.syn_flood_rate bị thay; value=None là bỏ khóa."""
    with open(runner.CONFIG_PATH, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["chosen"].pop("syn_flood_rate", None)
    if value is not None:
        cfg["chosen"]["syn_flood_rate"] = value
    path = lab.tmp_path / "experiment.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setattr(runner, "CONFIG_PATH", str(path))


def test_syn_flood_without_a_level_takes_the_rate_from_the_config(lab, monkeypatch):
    config_with_syn_rate(lab, monkeypatch, 1234)
    summary = runner.run_episode("syn_flood", "no_defense", False, steps=1, attack_start_step=1,
                                 out_dir=str(lab.tmp_path))
    assert arg_after(attack_commands(lab)[-1], "--rate") == "1234"
    assert summary["attack_level"] == "1234"


@pytest.mark.parametrize("value", [None, 0, -5, "2000", True])
def test_syn_flood_with_an_unusable_configured_rate_stops_before_the_lab(lab, monkeypatch, value):
    config_with_syn_rate(lab, monkeypatch, value)
    with pytest.raises(ValueError, match="syn_flood_rate"):
        attack_cmd_of(lab, "syn_flood")
    assert attack_commands(lab) == []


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
    seeds = [a for c in locust_commands(lab) for a in c if a.startswith("LOCUST_SEED=")]
    assert seeds == ["LOCUST_SEED=7", "LOCUST_SEED=1000007"]     # hai host không sinh chuỗi lựa chọn giống hệt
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


# ---- hai host benign (SPEC §4.1: C1, C2) và p95 trong cửa sổ tấn công ----

def ticking(lab, monkeypatch):
    """Timestamp telemetry tăng 5s mỗi lần đọc: hai lần đọc mốc, rồi bước n có t = 1000 + 5*(n+2)."""
    plain = lab.telemetry
    monkeypatch.setattr(lab, "telemetry", lambda: {**plain(), "timestamp": 1000.0 + 5.0 * (lab.telemetry_calls)})


def test_both_benign_hosts_generate_traffic_with_their_own_files(lab):
    runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path), run_tag="t")
    cmds = locust_commands(lab)
    assert [next(a for a in c if a.startswith("saferl_")) for c in cmds] == ["saferl_benign1", "saferl_benign2"]
    assert [c[c.index("--csv") + 1].rsplit("/", 1)[1] for c in cmds] == ["t_benign1", "t_benign2"]
    logs = [a.rsplit("/", 1)[1] for c in cmds for a in c if a.startswith("LOCUST_REQUEST_LOG=")]
    assert logs == ["t_benign1_requests.log", "t_benign2_requests.log"]


def test_locust_summary_pools_both_hosts_and_cuts_the_attack_window(lab, monkeypatch):
    ticking(lab, monkeypatch)
    lab.benign_logs = {"benign1": [(1012.0, 10.0, 1), (1017.0, 500.0, 1)],
                       "benign2": [(1022.0, 900.0, 1), (1024.0, 4000.0, 0)]}
    s = runner.run_episode("syn_flood", "no_defense", False, steps=3, attack_start_step=2, out_dir=str(lab.tmp_path))
    loc = s["locust"]
    assert (loc["requests"], loc["failures"], loc["success_pct"]) == (4, 1, 75.0)
    assert (loc["avg_latency_ms"], loc["p95_latency_ms"]) == (1352.5, 4000.0)
    assert loc["attack_window"] == {"requests": 3, "failures": 1, "p95_latency_ms": 4000.0}
    by = s["locust_by_host"]
    assert (by["benign1"]["requests"], by["benign2"]["requests"], by["benign2"]["failures"]) == (2, 2, 1)


def test_an_episode_without_an_attack_has_no_attack_window(lab):
    lab.benign_logs = {"benign1": [(1.0, 10.0, 1)], "benign2": [(1.0, 20.0, 1)]}
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert s["locust"]["attack_window"] is None and s["locust"]["requests"] == 2


def test_a_request_log_left_by_an_earlier_run_is_not_counted(lab):
    (lab.tmp_path / "locust").mkdir(exist_ok=True)
    (lab.tmp_path / "locust" / "t_benign1_requests.log").write_text("1.000,9999.0,0\n")
    lab.benign_logs = {"benign1": [(1.0, 10.0, 1)], "benign2": [(1.0, 20.0, 1)]}
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path), run_tag="t")
    assert (s["locust"]["requests"], s["locust"]["failures"]) == (2, 0)


def test_a_silent_benign_host_is_reported_not_averaged_away(lab):
    lab.benign_logs = {"benign1": [(1.0, 10.0, 1)]}
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path))
    assert "benign2" in s["locust"]["error"] and "requests" not in s["locust"]
    assert "error" in s["locust_by_host"]["benign2"]
    assert s["valid"] is False            # không tính được benign impact thì episode phải chạy lại


def test_attack_window_starts_at_the_previous_telemetry_when_a_step_runs_long(lab, monkeypatch):
    plain = lab.telemetry
    stamps = {1: 1000.0, 2: 1005.0, 3: 1010.0, 4: 1022.0, 5: 1027.0}     # bước 2 dài 12s
    monkeypatch.setattr(lab, "telemetry", lambda: {**plain(), "timestamp": stamps.get(lab.telemetry_calls, 1027.0)})
    lab.benign_logs = {"benign1": [(1008.0, 10.0, 1), (1012.0, 800.0, 1)], "benign2": [(1025.0, 20.0, 1)]}
    s = runner.run_episode("syn_flood", "no_defense", False, steps=3, attack_start_step=2, out_dir=str(lab.tmp_path))
    assert s["locust"]["attack_window"] == {"requests": 2, "failures": 0, "p95_latency_ms": 800.0}


# ---- decision log khi không có shield ----

def test_a_run_without_shield_writes_and_grades_a_decision_log(lab):
    s = runner.run_episode("benign_only", "static", False, steps=2, out_dir=str(lab.tmp_path), run_tag="t",
                           scenario_seed=4)
    with open(lab.tmp_path / "decisions_t.jsonl", encoding="utf-8") as f:
        recs = [json.loads(line) for line in f]
    assert [r["step"] for r in recs] == [1, 2]
    assert {(r["method"], r["scenario_seed"]) for r in recs} == {("static", 4)}
    assert s["checker"]["decision_log"]["n_steps"] == 2
    assert s["checker"]["decision_log"]["unsafe_proposal"] == 0


def test_a_dev_policy_without_shield_writes_no_decision_log(lab):
    s = runner.run_episode("benign_only", "ppo_mock", False, steps=1, out_dir=str(lab.tmp_path), run_tag="t")
    assert not (lab.tmp_path / "decisions_t.jsonl").exists() and s["checker"]["decision_log"] is None


def test_the_lab_records_no_reward(lab):
    # SPEC §12 không dùng reward; reward theo §10 (contract/reward.py) chỉ sim tính được, lab không ghi số nháp thay thế
    summary = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path), run_tag="r")
    with open(summary["step_csv"], encoding="utf-8") as f:
        header = f.readline().strip().split(",")
    assert "reward" not in header and "total_reward" not in summary


# ---- chạy lại cùng tên không được đè kết quả cũ ----

FILES = ("episode_{t}.csv", "summary_{t}.json", "decisions_{t}.jsonl", "snapshots_{t}.jsonl.gz",
         "locust/{t}_benign1_requests.log", "locust/{t}_benign2_requests.log")


def test_running_again_with_the_same_tag_keeps_the_earlier_results(lab):
    def go():
        return runner.run_episode("benign_only", "static", False, steps=1, out_dir=str(lab.tmp_path), run_tag="t")
    first = go()
    before = {f: (lab.tmp_path / f.format(t="t")).read_bytes() for f in FILES}
    assert [first["tag"], go()["tag"], go()["tag"]] == ["t", "t_v2", "t_v3"]
    assert {f: (lab.tmp_path / f.format(t="t")).read_bytes() for f in FILES} == before
    assert all((lab.tmp_path / f.format(t="t_v2")).exists() for f in FILES)


def test_the_tag_is_also_taken_when_only_the_shared_locust_folder_holds_it(lab):
    old = lab.tmp_path / "locust" / "t_benign1_requests.log"      # lượt trước ghi vào out_dir khác, log Locust dùng chung
    old.parent.mkdir(exist_ok=True)
    old.write_text("1.000,9999.0,0\n")
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(lab.tmp_path / "other"), run_tag="t")
    assert s["tag"] == "t_v2" and old.read_text() == "1.000,9999.0,0\n"


# ---- Locust chết giữa chừng: host benign im quá lâu thì lượt đo không hợp lệ ----

def _run_with_logs(lab, monkeypatch, benign2):
    ticking(lab, monkeypatch)        # cửa sổ đo: 1010 (mồi) đến 1035 (bước 5)
    lab.benign_logs = {"benign1": [(t, 10.0, 1) for t in (1012.0, 1016.0, 1020.0, 1024.0, 1028.0, 1032.0)],
                       "benign2": benign2}
    return runner.run_episode("benign_only", "no_defense", False, steps=5, out_dir=str(lab.tmp_path))


@pytest.mark.parametrize("benign2,silence", [
    ([(1012.0, 10.0, 1), (1016.0, 10.0, 1)], 19.0),        # chết giữa chừng
    ([(1030.0, 10.0, 1), (1033.0, 10.0, 1)], 20.0),        # khởi động muộn
])
def test_a_benign_host_that_goes_silent_invalidates_the_episode(lab, monkeypatch, benign2, silence):
    s = _run_with_logs(lab, monkeypatch, benign2)
    assert s["valid"] is False and s["locust"]["silent_hosts"] == ["benign2"]
    assert s["locust_by_host"]["benign2"]["max_silence_s"] == silence


def test_a_blocked_host_whose_requests_keep_failing_is_data_not_a_broken_generator(lab, monkeypatch):
    s = _run_with_logs(lab, monkeypatch, [(t, 4000.0, 0) for t in (1014.0, 1020.0, 1026.0, 1032.0)])
    assert s["valid"] is True and s["locust"]["silent_hosts"] == []
    assert (s["locust_by_host"]["benign1"]["max_silence_s"], s["locust_by_host"]["benign2"]["max_silence_s"]) == (4.0, 6.0)


# ---- log request của Locust được chép vào thư mục kết quả ----

def test_the_result_folder_gets_its_own_copy_of_the_request_logs(lab):
    out = lab.tmp_path / "out"
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(out), run_tag="t")
    for host in ("benign1", "benign2"):
        copy = out / f"t_{host}_requests.log"
        assert copy.read_bytes() == (lab.tmp_path / "locust" / f"t_{host}_requests.log").read_bytes()
        assert s["benign_request_logs"][host] == str(copy)


def test_an_aborted_episode_still_keeps_its_request_logs(lab):
    lab.telemetry_fails_at = 3                       # lỗi ở bước đầu, sau khi Locust đã chạy
    out = lab.tmp_path / "out"
    with pytest.raises(RuntimeError, match="telemetry"):
        runner.run_episode("benign_only", "no_defense", False, steps=2, out_dir=str(out), run_tag="t")
    assert (out / "t_benign1_requests.log").exists() and (out / "t_benign2_requests.log").exists()


def test_a_copied_log_in_the_result_folder_alone_already_takes_the_tag(lab):
    out = lab.tmp_path / "out"
    out.mkdir()
    (out / "t_benign1_requests.log").write_text("1.000,1.0,1\n")     # thư mục kết quả chép từ máy khác
    s = runner.run_episode("benign_only", "no_defense", False, steps=1, out_dir=str(out), run_tag="t")
    assert s["tag"] == "t_v2" and (out / "t_benign1_requests.log").read_text() == "1.000,1.0,1\n"


def test_the_attack_window_keeps_the_step_in_which_the_attacker_exits(lab, monkeypatch):
    ticking(lab, monkeypatch)                        # bước n: t = 1000 + 5*(n+2)
    polls = iter([None, 0, 0])                       # bước 2 còn sống, thoát trong bước 3
    monkeypatch.setattr(Proc, "poll", lambda p: next(polls, 0) if p.kind == "attack" else p.returncode)
    lab.benign_logs = {"benign1": [(1022.0, 800.0, 1), (1028.0, 10.0, 1)], "benign2": [(1017.0, 20.0, 1)]}
    s = runner.run_episode("syn_flood", "no_defense", False, steps=4, attack_start_step=2, out_dir=str(lab.tmp_path))
    assert s["locust"]["attack_window"] == {"requests": 2, "failures": 0, "p95_latency_ms": 800.0}


def test_the_csv_separates_the_proposal_from_what_the_gateway_executed(lab, monkeypatch):
    lab.per_ip = {"10.10.1.21": {"http_conns": 20, "http_pps": 50.0}}
    monkeypatch.setattr(lab, "enforce", lambda **kw: {"ok": True, "action": "no_op", "target": kw["target"]})
    s = runner.run_episode("benign_only", "static_rules", False, steps=1, out_dir=str(lab.tmp_path))
    with open(s["step_csv"], encoding="utf-8", newline="") as f:
        (row,) = csv.DictReader(f)
    assert (row["final_action"], row["executed_action"]) == ("rate_limit", "no_op")
