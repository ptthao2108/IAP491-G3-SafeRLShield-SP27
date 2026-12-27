"""Client HTTP trực tiếp tới gateway qua mgmt_net (SPEC §4.1: controller 10.10.99.10 gọi gateway 10.10.99.2).

Chỉ dùng thư viện chuẩn để chạy được trong container controller. Cùng giao diện và cùng quy ước lỗi với
`lab.gateway_client.GatewayClient` (đường docker exec của host): 4xx/5xx có thân JSON trả về như dữ liệu,
caller kiểm `ok`; lỗi kết nối hoặc thân không phải JSON thì RuntimeError. GET thử 2 lần, /enforce chỉ 1 lần.
"""
import http.client
import json
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

DEFAULT_URL = "http://10.10.99.2:8000"


class HttpGatewayClient:
    def __init__(self, base_url: str = DEFAULT_URL, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _call(self, path: str, method: str, payload: Optional[Dict[str, Any]] = None, retry: bool = True) -> Dict[str, Any]:
        """retry=False cho lệnh không idempotent: /enforce gửi lại sẽ áp luật lần hai và gia hạn timeout."""
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        attempts = 2 if retry else 1
        for attempt in range(attempts):
            req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
            try:
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                        raw = resp.read()
                except urllib.error.HTTPError as exc:       # 4xx/5xx: thân JSON là câu trả lời của gateway
                    raw = exc.read()
                return json.loads(raw.decode("utf-8"))
            except (OSError, http.client.HTTPException, ValueError) as exc:   # URLError, timeout, thân cụt, không phải JSON
                err = f"không phải JSON: {raw[:80]!r}" if isinstance(exc, ValueError) else repr(exc)
                if attempt == attempts - 1:
                    raise RuntimeError(f"gateway {method} {path} lỗi: {err}") from exc
        raise AssertionError("không tới được")

    def _get(self, path: str) -> Dict[str, Any]:
        return self._call(path, "GET")

    def health(self) -> Dict[str, Any]:
        return self._get("/health")

    def telemetry(self) -> Dict[str, Any]:
        # collector dời mốc delta ở mỗi lần gọi: gửi lại cho delta của cửa sổ vài ms, số liệu sai mà không báo lỗi
        return self._call("/telemetry", "GET", retry=False)

    def state(self) -> Dict[str, Any]:
        return self._get("/state")

    def ruleset(self) -> Dict[str, Any]:
        """`nft -j list ruleset`. Gateway báo lỗi thì raise: không được đọc lỗi thành ruleset rỗng (fail-closed)."""
        out = self._get("/ruleset")
        if not isinstance(out, dict) or "nftables" not in out:
            raise RuntimeError(f"gateway /ruleset lỗi: {out.get('error', out) if isinstance(out, dict) else out!r}")
        return out

    def enforce(self, action: str, target: str = "", ttl: int = 30, rate: Optional[int] = None,
                burst: int = 10) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"action": action, "target": target, "ttl": ttl, "burst": burst}
        if rate is not None:
            payload["rate"] = rate
        return self._call("/enforce", "POST", payload, retry=False)

    def rollback(self) -> Dict[str, Any]:
        return self._call("/rollback", "POST", {})
