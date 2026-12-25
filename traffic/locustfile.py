import os
import random
import time

from locust import HttpUser, between, events, task

_REQUEST_LOG = os.environ.get("LOCUST_REQUEST_LOG")
# Ngưỡng 4s của SPEC §12. Không có timeout thì request bị chặn treo mãi và không được ghi lại.
_TIMEOUT_S = float(os.environ.get("LOCUST_TIMEOUT_S", "4"))
# Không đóng thì user giữ một kết nối suốt lượt (nghỉ 0,5-2s, ngắn hơn keep-alive 5s của web): new_conn_rate = 0.
# Đóng sau mỗi request với xác suất 1/k: đa số kết nối ngắn, ít kết nối dài, trung bình k request.
_REQUESTS_PER_CONN = float(os.environ.get("LOCUST_REQUESTS_PER_CONN", "4"))
# Chỉ cố định các lựa chọn ngẫu nhiên (từ khóa, đóng kết nối); thứ tự chạy của greenlet vẫn lệch giữa các lượt.
if os.environ.get("LOCUST_SEED"):
    random.seed(int(os.environ["LOCUST_SEED"]))


@events.request.add_listener
def _log_request(response_time, exception, **kwargs):
    # Mỗi request một dòng "lúc xong,ms,1=ok" để script đo lọc đúng cửa sổ đo.
    if _REQUEST_LOG:
        with open(_REQUEST_LOG, "a") as f:
            f.write(f"{time.time():.3f},{response_time:.1f},{0 if exception else 1}\n")

def _headers():
    return {"Connection": "close"} if random.random() < 1 / _REQUESTS_PER_CONN else {}


class BenignUser(HttpUser):
    wait_time = between(0.5, 2.0)

    @task(4)
    def home(self):
        self.client.get("/", name="GET /", headers=_headers(), timeout=_TIMEOUT_S)

    @task(3)
    def items(self):
        self.client.get("/items", name="GET /items", headers=_headers(), timeout=_TIMEOUT_S)

    @task(2)
    def search(self):
        keyword = random.choice(["router", "security", "network", "switch"])
        self.client.get(f"/search?q={keyword}", name="GET /search", headers=_headers(), timeout=_TIMEOUT_S)

    @task(1)
    def login(self):
        self.client.post("/login", json={"username": "alice", "password": "pass123"}, name="POST /login", headers=_headers(), timeout=_TIMEOUT_S)
