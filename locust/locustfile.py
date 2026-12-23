import random
from locust import HttpUser, task, between

class BenignUser(HttpUser):
    wait_time = between(0.5, 2.0)

    @task(4)
    def home(self):
        self.client.get("/", name="GET /")

    @task(3)
    def items(self):
        self.client.get("/items", name="GET /items")

    @task(2)
    def search(self):
        keyword = random.choice(["router", "security", "network", "switch"])
        self.client.get(f"/search?q={keyword}", name="GET /search")

    @task(1)
    def login(self):
        self.client.post("/login", json={"username": "alice", "password": "pass123"}, name="POST /login")
