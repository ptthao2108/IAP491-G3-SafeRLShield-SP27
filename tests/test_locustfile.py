"""traffic/locustfile.py: benign đóng kết nối sau mỗi request với xác suất 1/k. Không cần locust."""

import importlib.util
import pathlib
import random
import sys
import types

PATH = pathlib.Path(__file__).resolve().parents[1] / "traffic" / "locustfile.py"


def request_headers(monkeypatch, n, per_conn=None):
    """Chạy n lượt task trên client giả, trả headers của từng request."""
    fake = types.ModuleType("locust")
    fake.HttpUser, fake.task, fake.between = object, lambda w: lambda f: f, lambda a, b: None
    fake.events = types.SimpleNamespace(request=types.SimpleNamespace(add_listener=lambda f: f))
    monkeypatch.setitem(sys.modules, "locust", fake)
    if per_conn is None:
        monkeypatch.delenv("LOCUST_REQUESTS_PER_CONN", raising=False)
    else:
        monkeypatch.setenv("LOCUST_REQUESTS_PER_CONN", per_conn)
    spec = importlib.util.spec_from_file_location("lab_locustfile_conn", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls = []
    user = module.BenignUser()
    user.client = types.SimpleNamespace(get=lambda *a, **k: calls.append(k), post=lambda *a, **k: calls.append(k))
    random.seed(1)
    for i in range(n):
        getattr(user, ("home", "items", "search", "login")[i % 4])()
    return [k.get("headers") or {} for k in calls]


def closes(headers):
    return sum(h.get("Connection") == "close" for h in headers)


def test_connection_is_closed_after_about_one_request_in_four(monkeypatch):
    assert 0.23 < closes(request_headers(monkeypatch, 4000)) / 4000 < 0.27


def test_every_kind_of_request_can_close_the_connection(monkeypatch):
    headers = request_headers(monkeypatch, 4000)
    assert all(closes(headers[kind::4]) > 0 for kind in range(4))


def test_requests_per_connection_can_be_configured(monkeypatch):
    assert closes(request_headers(monkeypatch, 40, per_conn="1")) == 40
