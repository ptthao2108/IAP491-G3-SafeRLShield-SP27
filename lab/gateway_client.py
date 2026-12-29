"""Client gọi saferl_gateway qua `docker exec` (đổi 2026-12-25 đêm, #37): gọi thẳng HTTP vào IP
container (10.10.99.2:8000) chỉ route được từ Linux host thật hoặc container cùng mạng, không chạy
được từ Windows host qua Docker Desktop/WSL2 (đã xác nhận: curl trong container OK, gọi thẳng từ
host Windows timeout). Mọi phần khác của lab/runner.py (prober, benign, attacker) đã dùng docker exec
từ đầu; đổi GatewayClient cho đồng nhất, không phải patch tạm."""

import json
import subprocess
from typing import Any, Dict, Optional


class GatewayClient:
    def __init__(self, container: str = "saferl_gateway", base_url: str = "http://127.0.0.1:8000",
                 timeout: float = 10.0) -> None:
        self.container = container
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _curl(self, path: str, method: str, payload: Dict[str, Any] = None, retry: bool = True) -> Dict[str, Any]:
        """retry=False cho lệnh không idempotent: /enforce gửi lại sẽ áp luật lần hai và gia hạn timeout."""
        cmd = ["docker", "exec", self.container, "curl", "-s", "-m", str(self.timeout), "-X", method]
        if payload is not None:
            cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(payload)]
        cmd.append(f"{self.base_url}{path}")
        attempts = 2 if retry else 1
        for attempt in range(attempts):
            result = subprocess.run(cmd, capture_output=True, timeout=self.timeout + 5)
            if result.returncode == 0 and result.stdout:
                try:
                    return json.loads(result.stdout.decode("utf-8"))
                except ValueError:
                    err = f"không phải JSON: {result.stdout[:80]!r}"
            else:
                err = result.stderr.decode("utf-8", "replace").strip() or f"exit {result.returncode}"
            if attempt == attempts - 1:
                raise RuntimeError(f"gateway {method} {path} lỗi: {err}")

    def _get(self, path: str) -> Dict[str, Any]:
        return self._curl(path, "GET")

    def _post(self, path: str, payload: Dict[str, Any] = None, retry: bool = True) -> Dict[str, Any]:
        return self._curl(path, "POST", payload if payload is not None else {}, retry)

    def health(self) -> Dict[str, Any]:
        return self._get("/health")

    def telemetry(self) -> Dict[str, Any]:
        return self._get("/telemetry")

    def state(self) -> Dict[str, Any]:
        return self._get("/state")

    def enforce(
        self,
        action: str,
        target: str = "",
        ttl: int = 30,
        rate: Optional[int] = None,
        burst: int = 10,
    ) -> Dict[str, Any]:
        payload = {"action": action, "target": target, "ttl": ttl, "burst": burst}
        if rate is not None:
            payload["rate"] = rate
        return self._post("/enforce", payload, retry=False)

    def rollback(self) -> Dict[str, Any]:
        return self._post("/rollback", {})
