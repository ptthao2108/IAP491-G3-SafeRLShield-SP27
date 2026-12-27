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
