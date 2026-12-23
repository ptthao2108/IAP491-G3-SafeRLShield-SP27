"""HTTP client for talking to saferl_gateway daemon (10.10.99.2:8000)."""

import json
import urllib.request
from typing import Any, Dict


class GatewayClient:
    def __init__(self, base_url: str = "http://10.10.99.2:8000", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str) -> Dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                if attempt == 1:
                    raise

    def _post(self, path: str, payload: Dict[str, Any] = None) -> Dict[str, Any]:
        data = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                if attempt == 1:
                    raise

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
        rate: int = 5,
        burst: int = 10,
    ) -> Dict[str, Any]:
        return self._post(
            "/enforce",
            {
                "action": action,
                "target": target,
                "ttl": ttl,
                "rate": rate,
                "burst": burst,
            },
        )

    def rollback(self) -> Dict[str, Any]:
        return self._post("/rollback", {})
