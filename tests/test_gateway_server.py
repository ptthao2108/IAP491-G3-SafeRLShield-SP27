"""gateway/server.py: GET /ruleset (chỉ đọc) cho controller đọc nft qua mgmt_net. Server thật trên cổng tạm, enforcer giả."""
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from gateway import enforcer as enforcer_mod
from gateway import server

server.enforcer._stop_event.set()                    # enforcer cấp module của gateway/server.py: dừng thread dọn TTL của nó

RULESET = {"nftables": [{"metainfo": {"version": "1.0"}}]}


class FakeEnforcer:
    def __init__(self):
        self.ruleset_error = None
        self.calls = []

    def enforce(self, **kw):
        self.calls.append(kw)
        return {"ok": True, "action": kw["action"]}

    def rollback(self):
        self.calls.append("rollback")
        return {"ok": True}

    def get_state(self):
        return {"active_rules": {}}

    def get_ruleset(self):
        if self.ruleset_error:
            raise RuntimeError(self.ruleset_error)
        return RULESET


@pytest.fixture
def api(monkeypatch):
    fake = FakeEnforcer()
    monkeypatch.setattr(server, "enforcer", fake)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.GatewayHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield fake, f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_ruleset_endpoint_returns_nft_json(api):
    _, base = api
    assert get(base + "/ruleset") == (200, RULESET)


def test_ruleset_endpoint_reports_error_instead_of_empty_ruleset(api):
    fake, base = api
    fake.ruleset_error = "nft: Operation not permitted"
    status, body = get(base + "/ruleset")
    assert status == 500 and body["ok"] is False and "Operation not permitted" in body["error"]


def test_ruleset_is_get_only(api):
    _, base = api
    req = urllib.request.Request(base + "/ruleset", data=b"", method="POST")  # thân rỗng: server trả 404 mà không đọc thân, thân lớn làm Windows ngắt kết nối
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 404


def test_enforcer_get_ruleset_parses_nft_json(monkeypatch):
    seen = []

    def fake_run(args, timeout=3.0):
        seen.append(args)
        return 0, json.dumps(RULESET), ""

    monkeypatch.setattr(enforcer_mod, "_run_nft", fake_run)
    enf = enforcer_mod.NftablesEnforcer()
    enf._stop_event.set()                            # thread dọn TTL không được sống tiếp sau test
    assert enf.get_ruleset() == RULESET
    assert seen == [["-j", "list", "ruleset"]]


def test_enforcer_get_ruleset_raises_when_nft_fails_or_output_is_not_json(monkeypatch):
    enf = enforcer_mod.NftablesEnforcer()
    enf._stop_event.set()
    monkeypatch.setattr(enforcer_mod, "_run_nft", lambda args, timeout=3.0: (1, "", "boom"))
    with pytest.raises(RuntimeError, match="boom"):
        enf.get_ruleset()
    monkeypatch.setattr(enforcer_mod, "_run_nft", lambda args, timeout=3.0: (0, "not json", ""))
    with pytest.raises(RuntimeError):
        enf.get_ruleset()


# ---------- /enforce kiểm kiểu thân yêu cầu (trước đây ttl sai kiểu làm handler sập, client thấy kết nối đứt) ----------

A1 = "10.10.1.21"


def post(url, body=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_enforce_passes_integer_fields_through_and_keeps_defaults(api):
    fake, base = api
    assert post(base + "/enforce", {"action": "block_ip", "target": A1, "ttl": 60})[0] == 200
    assert post(base + "/enforce", {"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150, "burst": 5})[0] == 200
    assert post(base + "/enforce", {})[0] == 200
    assert fake.calls == [
        dict(action="block_ip", target=A1, ttl=60, rate=None, burst=10),
        dict(action="rate_limit", target=A1, ttl=60, rate=150, burst=5),
        dict(action="no_op", target="", ttl=30, rate=None, burst=10),
    ]


@pytest.mark.parametrize("body", [
    {"action": "block_ip", "target": A1, "ttl": "60"},
    {"action": "block_ip", "target": A1, "ttl": 6.5},
    {"action": "block_ip", "target": A1, "ttl": True},
    {"action": "block_ip", "target": A1, "ttl": None},
    {"action": "block_ip", "target": A1, "ttl": [60]},
    {"action": "rate_limit", "target": A1, "ttl": 60, "rate": "150"},
    {"action": "rate_limit", "target": A1, "ttl": 60, "rate": 1.5},
    {"action": "rate_limit", "target": A1, "ttl": 60, "rate": True},
    {"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150, "burst": "10"},
    {"action": "rate_limit", "target": A1, "ttl": 60, "rate": 150, "burst": 0.5},
    {"action": 5, "target": A1},
    {"action": None, "target": A1},
    {"action": "block_ip", "target": 5},
])
def test_enforce_rejects_wrong_types_with_400_and_never_calls_the_enforcer(api, body):
    fake, base = api
    status, out = post(base + "/enforce", body)
    assert status == 400 and out["ok"] is False and out["error"]
    assert fake.calls == []


@pytest.mark.parametrize("raw", [b"[]", b'"x"', b"null", b"12", b"{oops"])
def test_enforce_rejects_a_body_that_is_not_a_json_object(api, raw):
    fake, base = api
    status, out = post(base + "/enforce", raw=raw)
    assert status == 400 and out["ok"] is False
    assert fake.calls == []


# ---------- giới hạn nguồn truy cập API: chỉ loopback, controller và host của mgmt_net (SPEC §13: API chưa có xác thực) ----------

@pytest.mark.parametrize("address,expected", [
    ("127.0.0.1", True), ("::1", True), ("10.10.99.10", True), ("10.10.99.254", True), ("::ffff:10.10.99.10", True),
    ("10.10.99.3", False),                                  # web_server cũng ở mgmt_net nhưng là bên bị tấn công
    ("10.10.1.21", False), ("10.10.1.11", False), ("10.10.2.10", False), ("172.18.0.1", False),
    ("::ffff:10.10.1.21", False), ("garbage", False), ("", False),
])
def test_default_allow_list_is_loopback_controller_and_bridge_host(address, expected):
    assert server.is_allowed(address) is expected


def test_parse_allowed_reads_a_comma_list_and_rejects_garbage():
    nets = server.parse_allowed("10.10.99.0/24, 127.0.0.0/8")
    assert [str(n) for n in nets] == ["10.10.99.0/24", "127.0.0.0/8"]
    for bad in ("", "10.10.99.0/24,abc", "999.1.1.1/8"):
        with pytest.raises(ValueError):
            server.parse_allowed(bad)


@pytest.mark.parametrize("method,path", [("GET", "/health"), ("GET", "/state"), ("GET", "/ruleset"),
                                         ("GET", "/telemetry"), ("POST", "/enforce"), ("POST", "/rollback")])
def test_a_source_outside_the_allow_list_gets_403_and_nothing_runs(api, monkeypatch, method, path):
    fake, base = api
    monkeypatch.setattr(server, "ALLOWED_NETWORKS", server.parse_allowed("10.10.99.0/24"))     # 127.0.0.1 không còn được phép
    if method == "GET":
        status, body = get(base + path)
    else:
        status, body = post(base + path, {"action": "block_ip", "target": A1, "ttl": 60})
    assert status == 403 and body["ok"] is False
    assert fake.calls == []
