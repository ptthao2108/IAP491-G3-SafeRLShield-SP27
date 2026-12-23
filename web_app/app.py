import time
from collections import deque
from fastapi import FastAPI, Request, HTTPException
from pydantic import BaseModel

app = FastAPI(title="SafeRL-Shield Protected Web Server")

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
    # Không đếm các lệnh gọi nội bộ từ Controller (/health, /metrics)
    if request.url.path not in ("/health", "/metrics"):
        stats["total_requests"] += 1
        req_timestamps.append(time.time())
    return await call_next(request)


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
