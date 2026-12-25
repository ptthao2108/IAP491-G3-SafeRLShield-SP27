"""lab/gateway_client.py: gọi gateway qua `docker exec` (đổi 2026-12-25, #37) vì gọi thẳng HTTP vào
IP container (10.10.99.2:8000) không route được từ Windows host (Docker Desktop/WSL2) — đã xác nhận
thật: `docker exec saferl_gateway curl 127.0.0.1:8000/health` OK, gọi thẳng từ host Windows timeout.
Không cần Docker thật: subprocess.run bị monkeypatch."""

import json
import subprocess

import pytest

from lab.gateway_client import GatewayClient


class Lab:
    def __init__(self, monkeypatch):
        self.calls = []
        self.responses = []  # list các (returncode, stdout_bytes, stderr_bytes), lấy theo thứ tự gọi
        monkeypatch.setattr(subprocess, "run", self.run)

    def run(self, cmd, **kw):
        self.calls.append(cmd)
        rc, out, err = self.responses.pop(0) if self.responses else (0, b'{"ok": true}', b"")
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)


@pytest.fixture
def lab(monkeypatch):
    return Lab(monkeypatch)


@pytest.fixture
def client():
    return GatewayClient()


def test_health_runs_through_docker_exec_not_direct_http(lab, client):
    client.health()
    assert lab.calls[0][:3] == ["docker", "exec", "saferl_gateway"]
    assert "curl" in lab.calls[0]
    assert lab.calls[0][-1] == "http://127.0.0.1:8000/health"
    assert "-X" in lab.calls[0] and "GET" in lab.calls[0]


def test_telemetry_parses_json_stdout(lab, client):
    lab.responses = [(0, b'{"pkt_rate": 123.4}', b"")]
    assert client.telemetry() == {"pkt_rate": 123.4}


def test_rollback_posts_empty_body(lab, client):
    client.rollback()
    cmd = lab.calls[0]
    assert cmd[-1] == "http://127.0.0.1:8000/rollback"
    assert "-X" in cmd and "POST" in cmd
    i = cmd.index("-d")
    assert json.loads(cmd[i + 1]) == {}


def test_enforce_posts_action_payload(lab, client):
    client.enforce("block_ip", target="10.10.1.21", ttl=60, rate=1, burst=2)
    cmd = lab.calls[0]
    assert cmd[-1] == "http://127.0.0.1:8000/enforce"
    i = cmd.index("-d")
    payload = json.loads(cmd[i + 1])
    assert payload == {"action": "block_ip", "target": "10.10.1.21", "ttl": 60, "rate": 1, "burst": 2}


def test_retries_once_then_succeeds(lab, client):
    lab.responses = [(1, b"", b"curl: (7) Failed to connect"), (0, b'{"ok": true}', b"")]
    assert client.health() == {"ok": True}
    assert len(lab.calls) == 2


def test_raises_with_the_reason_after_both_attempts_fail(lab, client):
    lab.responses = [(1, b"", b"curl: (7) Failed to connect"), (1, b"", b"curl: (7) Failed to connect")]
    with pytest.raises(RuntimeError) as e:
        client.health()
    assert "Failed to connect" in str(e.value)


# ---- retry chỉ cho lệnh idempotent: /enforce retry sẽ áp luật lần hai và gia hạn timeout ----

def test_enforce_is_not_retried_after_a_failure(lab, client):
    lab.responses = [(28, b"", b"curl: (28) Operation timed out")]
    with pytest.raises(RuntimeError, match="timed out"):
        client.enforce("block_ip", target="10.10.1.21", ttl=30)
    assert len(lab.calls) == 1


def test_rollback_is_still_retried_because_repeating_it_is_harmless(lab, client):
    lab.responses = [(1, b"", b"curl: (7) Failed to connect"), (0, b'{"ok": true}', b"")]
    assert client.rollback() == {"ok": True}
    assert len(lab.calls) == 2


def test_a_reply_that_is_not_json_raises_runtime_error_not_a_decode_error(lab, client):
    lab.responses = [(0, b"<html>502 Bad Gateway</html>", b"")]
    with pytest.raises(RuntimeError, match="JSON"):
        client.enforce("block_ip", target="10.10.1.21", ttl=30)
