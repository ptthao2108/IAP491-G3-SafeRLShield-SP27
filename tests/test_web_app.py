"""web_app/app.py: access log phải ghi IP nguồn thật của client (nhiệm vụ 1, 2026-12-25 đêm).

Dùng TestClient(client=(ip, port)) để giả client đến từ IP cho trước, không cần Docker.
"""

import logging

import pytest
from starlette.testclient import TestClient

from web_app.app import ACCESS_LOGGER_NAME, access_logger, app


@pytest.fixture
def client_from(caplog):
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER_NAME)
    # access_logger.propagate=False nên caplog (gắn ở root) không thấy record; gắn handler của caplog thẳng vào logger.
    access_logger.addHandler(caplog.handler)

    def make(ip, port=54321):
        return TestClient(app, client=(ip, port))

    yield make
    access_logger.removeHandler(caplog.handler)


def test_request_is_logged_with_the_real_source_ip(client_from, caplog):
    client_from("203.0.113.5").get("/")
    assert any("203.0.113.5" in r.message for r in caplog.records)


def test_two_different_clients_are_logged_with_their_own_ip(client_from, caplog):
    client_from("198.51.100.7").get("/items")
    client_from("198.51.100.9").get("/items")
    ips = [r.message for r in caplog.records]
    assert any("198.51.100.7" in m for m in ips)
    assert any("198.51.100.9" in m for m in ips)


def test_login_request_is_logged_with_the_source_ip_too(client_from, caplog):
    client_from("10.10.1.21").post("/login", json={"username": "alice", "password": "wrong"})
    assert any("10.10.1.21" in r.message for r in caplog.records)


def test_health_and_metrics_are_not_counted_but_are_still_logged_with_source_ip(client_from, caplog):
    # /health, /metrics không tính vào stats["total_requests"] (xem track_requests), nhưng vẫn phải
    # thấy trong access log nếu cần soi sau này: không được bị loại khỏi logging.
    client_from("10.10.99.10").get("/health")
    assert any("10.10.99.10" in r.message for r in caplog.records)


def test_log_line_includes_method_and_path(client_from, caplog):
    client_from("203.0.113.5").get("/search?q=router")
    assert any("203.0.113.5" in r.message and "GET" in r.message and "/search" in r.message
               for r in caplog.records)
