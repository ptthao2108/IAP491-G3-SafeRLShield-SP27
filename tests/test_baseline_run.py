"""Luồng chạy của scripts/baseline.py trên lab giả (không cần Docker)."""

import argparse
import io
import json
import sys

import pytest

from scripts import baseline

REAL_RESET_LAB = baseline.reset_lab
PROBE_LINE = json.dumps({"t": 100.0, "ok": True, "ms": 10.0}) + "\n"


class Stdin(io.TextIOWrapper):
    """stdin của Popen(text=True): không chỉ định encoding thì Windows dùng cp1252."""

    def __init__(self, encoding):
        self.raw_bytes = io.BytesIO()
        super().__init__(self.raw_bytes, encoding=encoding or "cp1252", newline="\n")

    def close(self):
        self.flush()


class Proc:
    def __init__(self, lab, running, returncode, stdout="", encoding=None):
        self.lab, self.running, self.exit_code = lab, running, returncode
        self.stdin = Stdin(encoding)
        self.stdout = io.StringIO(stdout)
        self.returncode = None
        self.killed = False

    def wait(self, timeout=None):
        if not self.killed:
            self.returncode = self.exit_code
            self.lab.in_container.discard(self.running)  # tiến trình tự xong
        return self.returncode

    def communicate(self, timeout=None):
        self.wait()
        return "log của attack\n", None

    def poll(self):
        return self.returncode

    def kill(self):
        # kill phía host KHÔNG dừng tiến trình bên trong container
        self.killed = True
        self.returncode = -9


class Lab:
    def __init__(self, monkeypatch, tmp_path):
        self.tmp_path = tmp_path
        self.in_container = set()  # (container, marker) đang chạy trong container
        self.procs = []
        self.attack_exit = 0
        self.probe_exit = 0
        self.locust_exit = 0
        self.commands = []
        self.probe_output = PROBE_LINE
        self.telemetry_error = None
        self.attack_packets = 100  # gói gateway thấy thêm sau mỗi lần đọc khi attack đang chạy
        self.attack_packets2 = 100  # như trên nhưng cho attacker2 (nhiệm vụ 4d: 2 attacker cùng lúc)
        self.packets = 0
        self.packets2 = 0
        monkeypatch.setattr(baseline, "ROOT", str(tmp_path))
        monkeypatch.setattr(baseline, "reset_lab", lambda: {"total": 0.0})
        monkeypatch.setattr(baseline, "read_power", lambda: "sac")
        monkeypatch.setattr(baseline, "read_counters", self.counters)
        monkeypatch.setattr(baseline, "gateway_telemetry", self.telemetry)
        monkeypatch.setattr(baseline, "dexec", self.dexec)
        monkeypatch.setattr(baseline, "sh", lambda *a, **k: (1, "", ""))
        monkeypatch.setattr(baseline.subprocess, "Popen", self.popen)
        monkeypatch.setattr(baseline.time, "sleep", lambda s: None)
        (tmp_path / "results" / "lab_runs" / "locust").mkdir(parents=True)
        self.out_dir = tmp_path / "out"
        self.out_dir.mkdir()

    def counters(self):
        if ("attacker1", "/app/attack_runner.py") in self.in_container:
            self.packets += self.attack_packets
        if ("attacker2", "/app/attack_runner.py") in self.in_container:
            self.packets2 += self.attack_packets2
        out = {}
        for o in baseline.HOSTS.values():
            val = self.packets if o == baseline.HOSTS["attacker1"] else (
                self.packets2 if o == baseline.HOSTS["attacker2"] else 0)
            for k in ("tot", "syn", "scan"):
                out[f"ip_{o}_{k}"] = val
        return out

    def telemetry(self):
        if self.telemetry_error:
            raise self.telemetry_error
        return {"collect_ms": 1.0, "web": {"metrics_ok": True, "total_requests": 1}, "conntrack": {"total": 0}}

    def dexec(self, container, *cmd, **kw):
        if cmd[:2] == ("python3", "-c"):  # lệnh dừng tiến trình: các đối số sau mã là marker
            self.in_container -= {(container, marker) for marker in cmd[3:]}
        if cmd[-1].endswith("cpu.stat"):
            return 0, "usage_usec 0\nnr_periods 0\nnr_throttled 0\n", ""
        return 0, "header\n", ""

    def popen(self, args, **kw):
        self.commands.append(list(args))
        if "locust" in args:
            container = args[args.index("locust") - 1]
            prefix = args[args.index("--csv") + 1].rsplit("/", 1)[1]
            folder = self.tmp_path / "results" / "lab_runs" / "locust"
            if not self.locust_exit:  # locust hỏng thì không có file kết quả
                (folder / f"{prefix}_stats.csv").write_text("Type,Name\n", encoding="utf-8")
                (folder / f"{prefix}_requests.log").write_text("100.0,10,1\n", encoding="utf-8")
            running = (container.removeprefix("saferl_"), "/app/locust/locustfile.py")
            proc = Proc(self, running, self.locust_exit)
        elif "/app/attack_runner.py" in args:
            container = args[2].removeprefix("saferl_")  # docker exec saferl_attackerN ...
            running = (container, "/app/attack_runner.py")
            proc = Proc(self, running, self.attack_exit)
        else:
            running = ("prober", "-")
            proc = Proc(self, running, self.probe_exit, self.probe_output, kw.get("encoding"))
            self.probe = proc
        self.in_container.add(running)
        self.procs.append(proc)
        return proc

    def run(self, phase, attackers=None):
        a = argparse.Namespace(window=5, warmup=0, attack_warmup=0, dt=5.0, users=5, syn_rate=50,
                               http_concurrency=25, ports="1-10", attackers=attackers or ["attacker1"])
        return baseline.run_phase(phase, a, str(self.out_dir), phase)


@pytest.fixture
def lab(monkeypatch, tmp_path):
    return Lab(monkeypatch, tmp_path)


# ---- lỗi 1: PROBE_SRC có tiếng Việt, console Windows là cp1252 ----

def test_probe_source_reaches_prober_when_windows_encoding_is_cp1252(lab):
    lab.run("idle")
    assert lab.probe.stdin.raw_bytes.getvalue().decode("utf-8") == baseline.PROBE_SRC


# ---- lỗi 2: attack hoặc probe hỏng vẫn được ghi như phase bình thường ----

def test_healthy_phase_is_valid(lab):
    assert lab.run("syn_flood")["valid"] is True


def test_failed_attack_makes_phase_invalid(lab):
    lab.attack_exit = 1
    result = lab.run("syn_flood")
    assert result["valid"] is False
    assert any("attack" in reason for reason in result["invalid_reasons"])


def test_failed_probe_makes_phase_invalid(lab):
    lab.probe_exit, lab.probe_output = 1, ""
    result = lab.run("syn_flood")
    assert result["valid"] is False
    assert any("probe" in reason for reason in result["invalid_reasons"])


def test_phase_on_battery_is_invalid(lab, monkeypatch):
    monkeypatch.setattr(baseline, "read_power", lambda: "pin")
    assert lab.run("syn_flood")["valid"] is False


# ---- lỗi 3: lỗi giữa chừng để lại traffic và mất dữ liệu thô ----

@pytest.mark.parametrize("error", [RuntimeError("telemetry timeout"), KeyboardInterrupt()])
def test_crash_mid_phase_stops_all_traffic(lab, error):
    lab.telemetry_error = error
    with pytest.raises(type(error)):
        lab.run("syn_flood")
    assert lab.in_container == set()
    assert all(p.returncode is not None for p in lab.procs)


def test_crash_mid_phase_keeps_raw_data(lab):
    lab.telemetry_error = RuntimeError("telemetry timeout")
    with pytest.raises(RuntimeError):
        lab.run("syn_flood")
    raw = json.loads((lab.out_dir / "syn_flood.json").read_text(encoding="utf-8"))
    assert "telemetry timeout" in raw["error"]
    assert raw["counters_before"] and raw["probes"]


# ---- lỗi 4: lượt không dùng được vẫn vào benign_lost_share ----

def run_main(monkeypatch, tmp_path, argv, results, sh=None):
    queue = iter(results)
    monkeypatch.setattr(baseline, "ROOT", str(tmp_path))
    monkeypatch.setattr(baseline, "LOG_FILE", None)
    monkeypatch.setattr(baseline, "read_power", lambda: "sac")
    monkeypatch.setattr(baseline, "sh", sh or (lambda *a, **k: (0, "abc\n", "")))
    monkeypatch.setattr(baseline, "get_cpus", lambda c: 1.0)
    monkeypatch.setattr(baseline, "run_phase", lambda *a: dict(next(queue)))
    monkeypatch.setattr(sys, "argv", ["baseline", *argv])
    baseline.main()
    (summary,) = (tmp_path / "results" / "baseline").glob("*/summary.json")
    return json.loads(summary.read_text(encoding="utf-8"))


def phase_result(good, valid=True, done=None):
    return {"benign_good": good, "benign_done": good if done is None else done,
            "valid": valid, "power": {"valid": valid}}


def test_invalid_benign_run_is_not_part_of_the_base(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign,syn_flood", "--repeats", "2"],
                       [phase_result(200), phase_result(180), phase_result(20, valid=False), phase_result(180)])
    assert summary["syn_flood_r1"]["benign_lost_share"] == 0.1
    assert summary["syn_flood_r2"]["benign_lost_share"] == 0.1


def test_invalid_attack_run_has_no_lost_share(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign,syn_flood"],
                       [phase_result(200), phase_result(None, valid=False)])
    assert summary["syn_flood"]["benign_lost_share"] is None


# ---- cụm 1, mục A4 ----

def test_requested_concurrency_levels_are_kept_in_summary(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign,http_flood", "--http-concurrency", "25,100"],
                       [phase_result(200), phase_result(180), phase_result(150)])
    assert summary["args"]["http_concurrency"] == "25,100"


def test_defaults_are_the_agreed_values(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign"], [phase_result(200)])
    assert summary["args"]["window"] == 30
    assert summary["args"]["http_concurrency"] == "200"
    assert summary["config"]["probe_interval_s"] == 0.5
    assert summary["config"]["probe_success_timeout_ms"] == 4000


def test_summary_records_uncommitted_code(monkeypatch, tmp_path):
    def sh(args, **kw):
        return 0, " M scripts/baseline.py\n" if "status" in args else "abc\n", ""
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign"], [phase_result(200)], sh=sh)
    assert summary["git_head"] == "abc"
    assert summary["git_dirty"] == [" M scripts/baseline.py"]


def test_web_rate_is_named_after_what_it_counts(lab):
    result = lab.run("idle")
    assert "web_received_rps" in result and "web_completed_rps" not in result


def test_addresses_and_thresholds_come_from_config(lab, monkeypatch):
    for name in ("WEB", "HOSTS", "IPS", "PROBE_SUCCESS_MS", "BENIGN_SLOW_MS", "PROBE_INTERVAL_S"):
        monkeypatch.setattr(baseline, name, getattr(baseline, name))  # trả lại sau test
    cfg = baseline.load_config()
    cfg["lab"]["web_ip"] = "10.9.9.9"
    cfg["chosen"]["probe_success_timeout_ms"] = 1000
    cfg["chosen"]["benign_slow_threshold_ms"] = 2000
    baseline.apply_config(cfg)
    lab.run("syn_flood")
    locust = next(c for c in lab.commands if "locust" in c)
    attack = next(c for c in lab.commands if "/app/attack_runner.py" in c)
    probe = next(c for c in lab.commands if "saferl_prober" in c)
    assert locust[locust.index("--host") + 1] == "http://10.9.9.9"
    assert "LOCUST_TIMEOUT_S=2.0" in locust
    assert attack[attack.index("--target") + 1] == "10.9.9.9"
    assert "http://10.9.9.9/health" in probe
    assert baseline.summarize_probes([{"ok": True, "ms": 1500.0}])["availability"] == 0.0
    assert baseline.count_good("100.0,1500,1\n100.0,2500,1\n", 100.0, 30) == 1


def test_locust_must_not_exit_nonzero_just_because_requests_failed(lab):
    lab.run("syn_flood")
    locust = next(c for c in lab.commands if "locust" in c)
    assert locust[locust.index("--exit-code-on-error") + 1] == "0"


def test_failed_locust_makes_phase_invalid_instead_of_crashing(lab):
    lab.locust_exit = 2
    result = lab.run("syn_flood")
    assert result["valid"] is False
    assert any("locust" in reason for reason in result["invalid_reasons"])


def test_probe_without_samples_makes_phase_invalid(lab):
    lab.probe_output = ""
    result = lab.run("syn_flood")
    assert result["valid"] is False
    assert any("probe" in reason for reason in result["invalid_reasons"])


def test_reset_stops_traffic_left_from_a_previous_run(lab, monkeypatch):
    monkeypatch.setattr(baseline, "sh", lambda *a, **k: (0, "", ""))
    lab.in_container = {("attacker1", "/app/attack_runner.py"), ("benign1", "/app/locust/locustfile.py")}
    steps = REAL_RESET_LAB()
    assert lab.in_container == set()
    assert "stop_traffic" in steps


def test_unreadable_conntrack_is_recorded_as_missing(lab, monkeypatch):
    tel = lab.telemetry()
    tel["conntrack"] = {"total": 7, "ok": False}
    monkeypatch.setattr(baseline, "gateway_telemetry", lambda: tel)
    lab.run("idle")
    raw = json.loads((lab.out_dir / "idle.json").read_text(encoding="utf-8"))
    assert raw["samples"][0]["conntrack_total"] is None


def test_benign_requests_per_connection_come_from_config(lab):
    lab.run("benign")
    locust = next(c for c in lab.commands if "locust" in c)
    assert "LOCUST_REQUESTS_PER_CONN=4" in locust


# ---- lỗi 7, 8, 9 và attack không gửi được gói ----

def test_first_packet_rate_uses_the_time_the_counters_were_read(lab, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(baseline.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(baseline.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))

    def counters():
        snapshot = {f"ip_{o}_{k}": int(clock[0] * 10) for o in baseline.HOSTS.values() for k in ("tot", "syn", "scan")}
        clock[0] += 1.0  # đọc counter mất 1s
        return snapshot

    monkeypatch.setattr(baseline, "read_counters", counters)
    lab.run("idle")
    raw = json.loads((lab.out_dir / "idle.json").read_text(encoding="utf-8"))
    assert raw["samples"][0]["pps"]["ip_21_tot"] == 10.0


def test_lost_share_divides_by_completed_requests_of_benign_only(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign,syn_flood"],
                       [phase_result(180, done=200), phase_result(150)])
    assert summary["syn_flood"]["benign_lost_share"] == 0.25  # SPEC §12: 1 - 150/200


def test_completed_requests_include_failures(lab, monkeypatch):
    real_popen = lab.popen

    def popen(args, **kw):
        proc = real_popen(args, **kw)
        if "locust" in args:
            name = args[args.index("--csv") + 1].rsplit("/", 1)[1]
            log = lab.tmp_path / "results" / "lab_runs" / "locust" / f"{name}_requests.log"
            log.write_text("100.0,10,1\n100.0,10,0\n", encoding="utf-8")
        return proc

    monkeypatch.setattr(baseline.subprocess, "Popen", popen)
    result = lab.run("benign")
    assert (result["benign_done"], result["benign_good"]) == (4, 2)


def test_check_keeps_the_error_when_web_ports_cannot_be_read(monkeypatch):
    error = "Error: No such container: saferl_web"
    monkeypatch.setattr(baseline, "sh", lambda args, **k: (1, "", error) if "/proc/net/tcp" in args else (0, "x", ""))
    monkeypatch.setattr(baseline, "dexec", lambda *a, **k: (0, "", ""))
    assert baseline.check_env()["web_listen"] == {"ok": False, "output": error}


def test_attack_with_no_packet_at_gateway_is_invalid(lab):
    lab.attack_packets = 0
    result = lab.run("syn_flood")
    assert result["valid"] is False
    assert any("gói" in reason for reason in result["invalid_reasons"])


def test_phase_without_attack_needs_no_attacker_packets(lab):
    assert lab.run("idle")["valid"] is True


# ---- hai attacker cùng lúc (nhiệm vụ 4d, 2026-12-25 đêm) ----

def test_attacker2_is_also_stopped_on_reset(lab):
    assert "attacker2" in baseline.TRAFFIC


def test_measure_phase_can_run_the_attack_from_both_attackers_at_once(lab):
    result = lab.run("http_flood", attackers=["attacker1", "attacker2"])
    attacks = [c for c in lab.commands if "/app/attack_runner.py" in c]
    containers = {c[2] for c in attacks}
    assert containers == {"saferl_attacker1", "saferl_attacker2"}
    assert result["valid"] is True


def test_measure_phase_is_invalid_if_either_attacker_sends_no_packets(lab):
    lab.attack_packets2 = 0
    result = lab.run("http_flood", attackers=["attacker1", "attacker2"])
    assert result["valid"] is False
    assert any("attacker2" in r for r in result["invalid_reasons"])


def test_measure_phase_keeps_single_attacker_default_behavior(lab):
    # không truyền attackers: vẫn chỉ chạy trên attacker1 như trước (không phá hành vi cũ)
    result = lab.run("syn_flood")
    attacks = [c for c in lab.commands if "/app/attack_runner.py" in c]
    assert {c[2] for c in attacks} == {"saferl_attacker1"}
    assert result["valid"] is True


def test_a_phase_listed_twice_keeps_both_runs_and_both_count_as_the_base(monkeypatch, tmp_path):
    summary = run_main(monkeypatch, tmp_path, ["--phases", "benign,syn_flood,benign"],
                       [phase_result(200), phase_result(75), phase_result(100)])
    assert (summary["benign"]["benign_good"], summary["benign_v2"]["benign_good"]) == (200, 100)
    assert summary["syn_flood"]["benign_lost_share"] == 0.5          # nền = trung bình của cả hai lượt benign
