"""SafeRL-Shield Gateway HTTP Daemon (lightweight stdlib ThreadingHTTPServer).

Runs inside `saferl_gateway` on 0.0.0.0:8000 (reachable from controller at 10.10.99.2:8000).
Không xác thực; chỉ nhận kết nối từ loopback, controller (10.10.99.10) và host của bridge mgmt_net (GATEWAY_API_ALLOW),
nguồn khác nhận 403 (kể cả web_server 10.10.99.3 và các host client_net). Chưa có xác thực (SPEC §13).
Endpoints:
  GET  /health     -> gateway daemon health check
  GET  /telemetry  -> nftables counters + conntrack + web health/metrics snapshot
  GET  /state      -> active enforcement rules & nftables state
  GET  /ruleset    -> `nft -j list ruleset` (chỉ đọc) cho checker/controller
  POST /enforce    -> apply no_op / rate_limit / block_ip / block_subnet / isolate_web / unblock
  POST /rollback   -> flush chain forward in table inet saferl_defense
"""

import ipaddress
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enforcer import NftablesEnforcer
from telemetry import TelemetryCollector

HOST = os.environ.get("GATEWAY_API_HOST", "0.0.0.0")
PORT = int(os.environ.get("GATEWAY_API_PORT", "8000"))

DEFAULT_ALLOW = "127.0.0.0/8,::1/128,10.10.99.10/32,10.10.99.254/32"          # loopback, controller, host của bridge mgmt_net


def parse_allowed(value):
    """"a,b,c" -> danh sách mạng; chuỗi rỗng hoặc có mục sai thì ValueError (không khởi động với danh sách rỗng ngầm)."""
    nets = [ipaddress.ip_network(part.strip(), strict=False) for part in str(value).split(",") if part.strip()]
    if not nets:
        raise ValueError("GATEWAY_API_ALLOW rỗng")
    return nets


ALLOWED_NETWORKS = parse_allowed(os.environ.get("GATEWAY_API_ALLOW", DEFAULT_ALLOW))


def is_allowed(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in ALLOWED_NETWORKS)


def _int_field(body, key, default):
    """Số nguyên thật (không nhận chuỗi, float, bool). Thiếu thì lấy mặc định; null chỉ hợp lệ với `rate`. Sai kiểu thì ValueError."""
    value = body.get(key, default)
    if value is None:
        return default if key == "rate" else _bad(key, value)
    if isinstance(value, bool) or not isinstance(value, int):
        _bad(key, value)
    return value


def _bad(key, value):
    raise ValueError(f"`{key}` phải là số nguyên, nhận {value!r}")


collector = TelemetryCollector()
enforcer = NftablesEnforcer()


class GatewayHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Silence per-request stdout noise to keep container logs light
        pass

    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _deny_unless_allowed(self) -> bool:
        if is_allowed(self.client_address[0]):
            return False
        try:                                     # đọc bỏ thân nhỏ để client không thấy kết nối bị reset trước khi nhận 403
            self.rfile.read(min(max(int(self.headers.get("Content-Length", "0")), 0), 65536))
        except ValueError:
            pass
        self._send_json(403, {"ok": False, "error": "nguồn không nằm trong GATEWAY_API_ALLOW"})
        return True

    def do_GET(self) -> None:  # noqa: N802
        if self._deny_unless_allowed():
            return
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "saferl_gateway"})
        elif path == "/telemetry":
            self._send_json(200, collector.collect())
        elif path == "/state":
            self._send_json(200, enforcer.get_state())
        elif path == "/ruleset":
            try:
                self._send_json(200, enforcer.get_ruleset())
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": str(exc)})
        else:
            self._send_json(404, {"error": f"Not found: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        if self._deny_unless_allowed():
            return
        path = self.path.split("?", 1)[0]
        if path == "/enforce":
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
                return
            try:
                if not isinstance(body, dict):
                    raise ValueError("thân yêu cầu phải là đối tượng JSON")
                action, target = body.get("action", "no_op"), body.get("target", "")
                if not isinstance(action, str) or not isinstance(target, str):
                    raise ValueError("`action` và `target` phải là chuỗi")
                args = dict(action=action, target=target, ttl=_int_field(body, "ttl", 30),
                            rate=_int_field(body, "rate", None),
                            burst=_int_field(body, "burst", 10))
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return
            res = enforcer.enforce(**args)
            self._send_json(200 if res.get("ok") else 400, res)
        elif path == "/rollback":
            res = enforcer.rollback()
            self._send_json(200 if res.get("ok") else 500, res)
        else:
            self._send_json(404, {"error": f"Not found: {path}"})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), GatewayHandler)
    print(f"[saferl_gateway] API listening on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
