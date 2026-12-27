"""SafeRL-Shield Gateway HTTP Daemon (lightweight stdlib ThreadingHTTPServer).

Runs inside `saferl_gateway` on 0.0.0.0:8000 (reachable from controller at 10.10.99.2:8000).
Endpoints:
  GET  /health     -> gateway daemon health check
  GET  /telemetry  -> nftables counters + conntrack + web health/metrics snapshot
  GET  /state      -> active enforcement rules & nftables state
  GET  /ruleset    -> `nft -j list ruleset` (chỉ đọc) cho checker/controller
  POST /enforce    -> apply no_op / rate_limit / block_ip / block_subnet
  POST /rollback   -> flush chain forward in table inet saferl_defense
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enforcer import NftablesEnforcer
from telemetry import TelemetryCollector

HOST = os.environ.get("GATEWAY_API_HOST", "0.0.0.0")
PORT = int(os.environ.get("GATEWAY_API_PORT", "8000"))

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

    def do_GET(self) -> None:  # noqa: N802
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
        path = self.path.split("?", 1)[0]
        if path == "/enforce":
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
                return
            res = enforcer.enforce(
                action=body.get("action", "no_op"),
                target=body.get("target", ""),
                ttl=int(body.get("ttl", 30)),
                rate=int(body["rate"]) if body.get("rate") is not None else None,
                burst=int(body.get("burst", 10)),
            )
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
