"""controller/loop.py + lab/controller_client.py: kênh một-dòng-JSON giữa host và tiến trình controller.
Phần cuối chạy tiến trình thật (`python -m controller.loop`) với gateway giả qua HTTP thật; không cần Docker."""
import io
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from controller.loop import serve
from lab import reset
from lab.controller_client import CONTAINER_CMD, RemoteController
from tests.test_controller_agent import FLOOD, PROBE, FakeGateway

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INIT = {"cmd": "init", "policy": "static_rules", "use_shield": True, "rate_limit_pps": 150, "policy_ttl": None}


def run_serve(lines, gateway=None):
    out = io.StringIO()
    serve(io.StringIO("".join(json.dumps(x) + "\n" if not isinstance(x, str) else x + "\n" for x in lines)), out,
          gateway or FakeGateway(FLOOD))
    return [json.loads(l) for l in out.getvalue().splitlines()]


def step(n, probe=PROBE, attack=True):
    return {"cmd": "step", "step": n, "probe": probe, "attack_active": attack}


def test_init_step_close_sequence_returns_records():
    init, s1, close = run_serve([INIT, step(1), {"cmd": "close"}])
    assert init["ok"] and init["policy_version"] and init["action_names"]["7"] == "rate_limit_S2"
    assert s1["ok"] and s1["rec"]["verdict"] == "ALLOW" and s1["rec"]["decision_record"]["proposal_id"] == 7
    assert close == {"ok": True}


def test_step_before_init_is_an_error_not_a_guess():
    (resp,) = run_serve([step(1)])
    assert resp["ok"] is False and "init" in resp["error"]


def test_malformed_line_and_unknown_command_are_reported_and_loop_continues():
    bad, unknown, init = run_serve(["{không phải json", {"cmd": "nhảy"}, INIT])
    assert bad["ok"] is False and unknown["ok"] is False and init["ok"] is True


def test_step_numbers_must_follow_one_by_one():
    _, ok, skipped = run_serve([INIT, step(1), step(3)])
    assert ok["ok"] is True and skipped["ok"] is False and "bước" in skipped["error"]


def test_bad_policy_name_fails_init():
    (resp,) = run_serve([{**INIT, "policy": "nope"}])
    assert resp["ok"] is False and "Unknown policy" in resp["error"]


def test_gateway_failure_in_a_step_is_reported_to_the_host():
    gw = FakeGateway(FLOOD)
    gw.telemetry_error = "timeout"
    _, resp = run_serve([INIT, step(1)], gw)
    assert resp["ok"] is False and "timeout" in resp["error"]


# ---------- tiến trình thật + gateway giả qua HTTP ----------

class HttpGateway:
    def __init__(self):
        self.enforced, self.rollbacks = [], 0
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, body, code=200):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                src = FakeGateway(FLOOD)
                body = {"/telemetry": src.telemetry, "/state": src.state, "/ruleset": src.ruleset}[self.path]()
                self._send(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/rollback":
                    gw.rollbacks += 1
                    return self._send({"ok": True})
                gw.enforced.append(body)
                self._send({"ok": True, "action": body["action"], "target": body["target"], "ttl": body["ttl"],
                            "enforce_ms": 1.0})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"


@pytest.fixture
def http_gw():
    g = HttpGateway()
    yield g
    g.httpd.shutdown()
    g.httpd.server_close()


def spawn(url, **kw):
    cmd = [sys.executable, "-m", "controller.loop", "--gateway-url", url] + kw.pop("extra", [])
    env = {**os.environ, "PYTHONPATH": ROOT, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
    return RemoteController(cmd, env=env, cwd=ROOT, policy_name="static_rules", use_shield=True, rate_limit_pps=150,
                            **kw)


def test_real_process_runs_a_shielded_step_against_a_real_http_gateway(http_gw):
    ctl = spawn(http_gw.url)
    try:
        rec = ctl.step(1, PROBE, True)
        assert rec["verdict"] == "ALLOW" and rec["done"]["action"] == "rate_limit" and rec["mitigation"] is True
        assert http_gw.enforced == [{"action": "rate_limit", "target": "10.10.1.21", "ttl": 60, "burst": 10, "rate": 150}]
        assert ctl.policy_version and ctl.action_names[7] == "rate_limit_S2"
    finally:
        ctl.close()


def test_real_process_error_in_a_step_raises_on_the_host(http_gw):
    ctl = spawn(http_gw.url)
    try:
        ctl.step(1, PROBE, True)
        with pytest.raises(RuntimeError, match="bước"):
            ctl.step(5, PROBE, True)                    # nhảy bước
    finally:
        ctl.close()


def test_host_sees_a_dead_controller_instead_of_hanging(http_gw):
    ctl = spawn(http_gw.url)
    ctl._proc.kill()
    with pytest.raises(RuntimeError, match="controller"):
        ctl.step(1, PROBE, True)
    ctl.close()


def test_controller_rolls_back_rules_and_exits_when_the_host_goes_silent(http_gw):
    ctl = spawn(http_gw.url, extra=["--idle-timeout", "1"])
    ctl.step(1, PROBE, True)
    deadline = time.time() + 15
    while ctl._proc.poll() is None and time.time() < deadline:
        time.sleep(0.1)
    assert ctl._proc.poll() == 3 and http_gw.rollbacks == 1          # host chết giữa episode: rule không treo
    ctl.close()


def test_step_that_exceeds_the_timeout_raises_and_kills_the_process(http_gw):
    ctl = spawn(http_gw.url, step_timeout=0.001)
    with pytest.raises(RuntimeError, match="quá"):
        ctl.step(1, PROBE, True)
    assert ctl._proc.poll() is not None
    ctl.close()


def test_host_closing_stdin_without_close_makes_the_controller_roll_back(http_gw):
    ctl = spawn(http_gw.url)
    ctl.step(1, PROBE, True)
    ctl._proc.stdin.close()                          # host chết (Ctrl-C, crash): rule như block_long không được treo
    assert ctl._proc.wait(timeout=15) == 0
    assert http_gw.rollbacks == 1
    ctl.close()


def test_clean_close_does_not_roll_back_by_itself(http_gw):
    ctl = spawn(http_gw.url)
    ctl.step(1, PROBE, True)
    ctl.close()
    assert http_gw.rollbacks == 0                    # rollback cuối episode là việc của runner


def test_serve_rolls_back_on_eof_only_after_init():
    class Gw(FakeGateway):
        rollbacks = 0

        def rollback(self):
            self.rollbacks += 1
            return {"ok": True}

    gw = Gw(FLOOD)
    run_serve([], gw)
    assert gw.rollbacks == 0                         # chưa init thì chưa có gì để gỡ
    run_serve([INIT, step(1)], gw)
    assert gw.rollbacks == 1


def test_serve_survives_a_failing_rollback_on_eof():
    class Gw(FakeGateway):
        def rollback(self):
            raise RuntimeError("gateway chết")

    assert [r["ok"] for r in run_serve([INIT, step(1)], Gw(FLOOD))] == [True, True]


def test_container_idle_timeout_outlasts_the_slowest_reset_before_step_one():
    # Host im lặng từ lệnh init tới bước 1: reset chậm nhất + sleep(6) khởi động Locust + chờ hạn bước 1 (5s).
    assert "--idle-timeout" in CONTAINER_CMD
    idle = float(CONTAINER_CMD[CONTAINER_CMD.index("--idle-timeout") + 1])
    assert idle > reset.SOCKETS_QUIET_TIMEOUT_S + reset.WEB_READY_TIMEOUT_S + 6.0 + 5.0


def test_rollback_after_host_loss_still_runs_when_closing_the_controller_raises(monkeypatch):
    import controller.loop as loop_mod

    class Gw(FakeGateway):
        rollbacks = 0

        def rollback(self):
            self.rollbacks += 1
            return {"ok": True}

    class Boom(loop_mod.EpisodeController):
        def close(self):
            raise OSError("không đóng được log")

    monkeypatch.setattr(loop_mod, "EpisodeController", Boom)
    gw = Gw(FLOOD)
    with pytest.raises(OSError):
        run_serve([INIT, step(1)], gw)
    assert gw.rollbacks == 1


def test_step_timeout_kills_the_controller_process_inside_the_container_too(http_gw):
    killed = []
    ctl = spawn(http_gw.url, step_timeout=0.001, kill_remote=lambda: killed.append(1))
    with pytest.raises(RuntimeError, match="quá"):
        ctl.step(1, PROBE, True)
    assert killed == [1]                              # kill của docker exec ở host không dừng được tiến trình trong container
    ctl.close()
    assert killed == [1]


def test_default_remote_kill_targets_the_controller_loop_inside_the_container(monkeypatch):
    from lab import controller_client
    seen = []
    monkeypatch.setattr(controller_client.subprocess, "run", lambda cmd, **kw: seen.append(cmd))
    controller_client.kill_in_container()
    assert seen[0][:4] == ["docker", "exec", controller_client.CONTAINER, "python"]
    assert seen[0][-1] == "controller.loop"


def test_init_with_a_model_path_returns_the_model_identity():
    init, s1, _ = run_serve([{**INIT, "policy": "ppo", "model_path": "models/model1/policy.npz"}, step(1, attack=False),
                             {"cmd": "close"}])
    assert init["ok"] and init["model"]["model_id"] == "model1" and init["model"]["train_seed"] == 0
    assert s1["ok"] and s1["rec"]["proposal"]["reason"].startswith("ppo_id=")


def test_init_without_a_model_reports_model_null():
    (init,) = run_serve([INIT])
    assert init["ok"] and init["model"] is None


def test_init_ppo_without_model_path_or_with_a_missing_file_fails_init():
    a, b = run_serve([{**INIT, "policy": "ppo"}])[0], run_serve([{**INIT, "policy": "ppo", "model_path": "models/khong_co/p.npz"}])[0]
    assert a["ok"] is False and "model" in a["error"] and b["ok"] is False and "FileNotFoundError" in b["error"]


def test_real_process_loads_the_model_and_steps_through_the_shield(http_gw):
    cmd = [sys.executable, "-m", "controller.loop", "--gateway-url", http_gw.url]
    env = {**os.environ, "PYTHONPATH": ROOT, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
    ctl = RemoteController(cmd, env=env, cwd=ROOT, policy_name="ppo", use_shield=True, rate_limit_pps=150,
                           model_path="models/model1/policy.npz")
    try:
        assert ctl.model_info["model_id"] == "model1" and ctl.model_info["train_seed"] == 0
        rec = ctl.step(1, PROBE, False)
        assert rec["proposal"]["reason"].startswith("ppo_id=") and rec["verdict"] in ("ALLOW", "DENY", "SUBSTITUTE")
    finally:
        ctl.close()


def test_init_tells_the_host_whether_to_write_a_decision_log():
    (with_log,) = run_serve([{**INIT, "policy": "static", "use_shield": False}])
    (without,) = run_serve([{**INIT, "use_shield": False}])
    assert with_log["decision_log"] is True and len(with_log["policy_version"]) == 12
    assert without["decision_log"] is False
