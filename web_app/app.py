import logging
import time
from collections import deque
from fastapi import FastAPI, Request, HTTPException
from pydantic import BaseModel

app = FastAPI(title="SafeRL-Shield Protected Web Server")

# Access log riêng, ghi IP nguồn thật của client (nhiệm vụ 1, 2026-12-25): cần cho mitigation HTTP
# flood/brute-force đếm theo IP sau này (SPEC §4.0 ghi "web hiện chưa ghi IP nguồn", Y10).
ACCESS_LOGGER_NAME = "saferl.access"
access_logger = logging.getLogger(ACCESS_LOGGER_NAME)
if not access_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    access_logger.addHandler(_handler)
    access_logger.setLevel(logging.INFO)
    access_logger.propagate = False

# Dữ liệu mẫu trong RAM (nhẹ, không cần DB)
ITEMS = [
    {"id": 1, "name": "Router X1", "category": "network"},
    {"id": 2, "name": "Firewall Pro", "category": "security"},
    {"id": 3, "name": "Switch 24P", "category": "network"},
    {"id": 4, "name": "IDS Sensor", "category": "security"},
]
USERS = {"alice": "pass123", "bob": "secret456"}

# Bộ đếm đơn giản cho Telemetry (chỉ lưu timestamp các request trong 60s gần nhất)
req_timestamps = deque(maxlen=5000)
stats = {"total_requests": 0, "login_failed": 0}


@app.middleware("http")
async def track_requests(request: Request, call_next):
    # Không đếm các lệnh gọi nội bộ từ Controller (/health, /metrics), nhưng vẫn ghi access log
    # kèm IP nguồn thật cho mọi request (kể cả /health, /metrics) để soi mitigation sau này.
    if request.url.path not in ("/health", "/metrics"):
        stats["total_requests"] += 1
        req_timestamps.append(time.time())
    response = await call_next(request)
    client_ip = request.client.host if request.client else "-"
    access_logger.info("%s %s %s -> %s", client_ip, request.method, request.url.path, response.status_code)
    return response


class LoginPayload(BaseModel):
    username: str
    password: str


@app.get("/")
def home():
    time.sleep(0.01)  # Giả lập độ trễ render 10ms
    return {"service": "SafeRL-Shield Web", "status": "running"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/items")
def list_items():
    time.sleep(0.02)  # Giả lập truy vấn 20ms
    return {"items": ITEMS}


@app.get("/search")
def search_items(q: str = ""):
    time.sleep(0.03)  # Giả lập tìm kiếm nặng hơn một chút (30ms)
    results = [i for i in ITEMS if q.lower() in i["name"].lower() or q.lower() in i["category"].lower()]
    return {"query": q, "results": results}


@app.post("/login")
def login(payload: LoginPayload):
    time.sleep(0.02)
    if USERS.get(payload.username) == payload.password:
        return {"message": "login success", "user": payload.username}
    stats["login_failed"] += 1
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/metrics")
def metrics(request: Request):
    # Chỉ cho phép Controller ở Management Subnet (10.10.99.0/24) đọc metrics
    client_ip = request.client.host if request.client else ""
    if not client_ip.startswith("10.10.99."):
        raise HTTPException(status_code=403, detail="Forbidden")

    now = time.time()
    req_last_10s = sum(1 for t in req_timestamps if now - t <= 10.0)
    return {
        "total_requests": stats["total_requests"],
        "rps_10s": round(req_last_10s / 10.0, 2),
        "login_failed": stats["login_failed"],
    }
