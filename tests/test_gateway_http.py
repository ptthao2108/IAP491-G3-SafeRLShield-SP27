"""lab/gateway_http.py: client HTTP trực tiếp tới gateway qua mgmt_net (không docker exec). Server HTTP thật trên cổng tạm."""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lab.gateway_http import HttpGatewayClient


class Gateway:
    """Gateway giả: trả `responses[(method, path)]` (code, body bytes) và đếm số lần gọi."""

    def __init__(self):
        self.responses = {}
        self.calls = []
        self.bodies = []
        gw = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self, method):
                length = int(self.headers.get("Content-Length", "0"))
                gw.bodies.append(json.loads(self.rfile.read(length)) if length else None)
                gw.calls.append((method, self.path))
                seq = gw.responses.get((method, self.path), (200, b"{}"))
                code, body = seq.pop(0) if isinstance(seq, list) and len(seq) > 1 else (seq[0] if isinstance(seq, list) else seq)
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._serve("GET")

            def do_POST(self):
                self._serve("POST")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"


@pytest.fixture
def gw():
    g = Gateway()
    yield g
    g.httpd.shutdown()
    g.httpd.server_close()


def client(g, **kw):
    return HttpGatewayClient(g.url, timeout=2.0, **kw)


def test_get_endpoints_return_parsed_json(gw):
    gw.responses[("GET", "/state")] = (200, b'{"active_rules": {"a": 1}}')
    gw.responses[("GET", "/telemetry")] = (200, b'{"timestamp": 1.0}')
    c = client(gw)
    assert c.state() == {"active_rules": {"a": 1}} and c.telemetry() == {"timestamp": 1.0}


def test_enforce_posts_payload_and_returns_gateway_refusal_as_data(gw):
    gw.responses[("POST", "/enforce")] = (400, b'{"ok": false, "error": "ttl"}')
    out = client(gw).enforce(action="rate_limit", target="10.10.1.21", ttl=60, rate=150, burst=10)
    assert out == {"ok": False, "error": "ttl"}                         # 4xx như GatewayClient: caller kiểm `ok`
    assert gw.bodies == [{"action": "rate_limit", "target": "10.10.1.21", "ttl": 60, "burst": 10, "rate": 150}]


def test_enforce_is_never_retried(gw):
    gw.responses[("POST", "/enforce")] = (200, b"not json")
    with pytest.raises(RuntimeError):
        client(gw).enforce(action="block_ip", target="10.10.1.21", ttl=60)
    assert gw.calls.count(("POST", "/enforce")) == 1                   # gửi lại sẽ áp luật hai lần


def test_get_retries_once_then_succeeds(gw):
    gw.responses[("GET", "/state")] = [(200, b"garbage"), (200, b'{"ok": true}')]
    assert client(gw).state() == {"ok": True}
    assert gw.calls.count(("GET", "/state")) == 2


def test_get_gives_up_after_two_bad_answers(gw):
    gw.responses[("GET", "/state")] = (200, b"garbage")
    with pytest.raises(RuntimeError, match="/state"):
        client(gw).state()
    assert gw.calls.count(("GET", "/state")) == 2


def test_unreachable_gateway_raises_runtime_error():
    with pytest.raises(RuntimeError):
        HttpGatewayClient("http://127.0.0.1:9", timeout=0.5).state()


def test_ruleset_returns_nft_json_and_raises_on_gateway_error(gw):
    gw.responses[("GET", "/ruleset")] = (200, b'{"nftables": []}')
    assert client(gw).ruleset() == {"nftables": []}
    gw.responses[("GET", "/ruleset")] = (500, b'{"ok": false, "error": "nft failed"}')
    with pytest.raises(RuntimeError, match="nft failed"):              # lỗi không được đọc thành ruleset rỗng (fail-closed)
        client(gw).ruleset()


def test_rollback_posts(gw):
    gw.responses[("POST", "/rollback")] = (200, b'{"ok": true}')
    assert client(gw).rollback() == {"ok": True} and gw.calls == [("POST", "/rollback")]


class TruncatingServer:
    """Hứa Content-Length 100 nhưng gửi 1 byte rồi đóng: client thấy IncompleteRead (HTTPException, không phải OSError)."""

    def __init__(self):
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            conn.settimeout(2)
            try:
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
            except OSError:
                pass
            conn.close()


@pytest.fixture
def truncating():
    srv = TruncatingServer()
    yield srv
    srv.sock.close()


def test_truncated_answer_is_a_runtime_error_and_get_is_retried_once(truncating):
    with pytest.raises(RuntimeError, match="gateway GET /state"):
        HttpGatewayClient(truncating.url, timeout=2.0).state()
    assert truncating.connections == 2


def test_truncated_answer_to_enforce_is_a_runtime_error_and_not_retried(truncating):
    with pytest.raises(RuntimeError, match="gateway POST /enforce"):
        HttpGatewayClient(truncating.url, timeout=2.0).enforce("block", "10.10.1.21", 30)
    assert truncating.connections == 1


def test_telemetry_is_never_retried(gw):
    gw.responses[("GET", "/telemetry")] = [(500, b"nope"), (200, b'{"timestamp": 1.0}')]
    with pytest.raises(RuntimeError, match="telemetry"):
        client(gw).telemetry()                        # gửi lại sẽ cho delta của cửa sổ vài ms: số liệu sai mà không báo lỗi
    assert gw.calls == [("GET", "/telemetry")]
