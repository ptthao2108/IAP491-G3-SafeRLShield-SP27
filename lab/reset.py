"""Reset lab giữa các episode (SPEC §9): rule, conntrack, web server, counter.

Chỉ chạm `table inet saferl_defense` (không flush ruleset). Bước nào lỗi thì raise, không chạy tiếp:
episode chạy trên lab chưa sạch cho số liệu lẫn trạng thái cũ.
"""

import os
import subprocess
import time
from typing import Dict

import yaml

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "experiment.yaml")
WEB_READY_TIMEOUT_S = 60.0
WEB_READY_POLL_S = 0.5

# `kill` của `docker exec` ở host không dừng được tiến trình trong container, nên diệt từ bên trong theo cmdline
# (cùng cách `scripts/baseline.py`).
_KILL_SRC = """
import os, signal, sys
for pid in os.listdir("/proc"):
    if pid.isdigit() and int(pid) != os.getpid():
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                args = f.read().decode("utf-8", "replace").split("\\0")
            if {os.path.basename(args[0]), *args} & set(sys.argv[1:]):
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass
"""
TRAFFIC = {
    "saferl_attacker1": ("/app/attack_runner.py", "nmap"),
    "saferl_attacker2": ("/app/attack_runner.py", "nmap"),
    "saferl_benign1": ("/app/locust/locustfile.py",),
    "saferl_benign2": ("/app/locust/locustfile.py",),
}

_PROBE_SRC = "import urllib.request,sys;urllib.request.urlopen(sys.argv[1],timeout=1)"


def _docker(*args: str, what: str) -> None:
    try:
        result = subprocess.run(["docker", *args], capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"reset: {what} quá 120s") from None
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"reset: {what} lỗi: {detail or f'exit {result.returncode}'}")


def stop_traffic() -> None:
    """Dừng benign và attack còn chạy trong container. Raise nếu một container không dừng được."""
    for container, markers in TRAFFIC.items():
        _docker("exec", container, "python3", "-c", _KILL_SRC, *markers, what=f"dừng traffic ở {container}")


def _wait_web_ready(url: str) -> None:
    deadline = time.monotonic() + WEB_READY_TIMEOUT_S
    while time.monotonic() < deadline:
        try:
            probe = subprocess.run(["docker", "exec", "saferl_prober", "python3", "-c", _PROBE_SRC, url],
                                   capture_output=True, timeout=30)
            if probe.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass  # probe treo cũng là web chưa sẵn sàng; hết hạn thì báo lỗi của reset bên dưới
        time.sleep(WEB_READY_POLL_S)
    raise RuntimeError(f"reset: web không lên lại sau {WEB_READY_TIMEOUT_S:.0f}s")


def reset_lab(gw) -> Dict[str, float]:
    """Dừng traffic sót, gỡ rule, xóa conntrack, restart web, chờ web trả lời qua prober, xóa counter. Trả giây từng bước."""
    with open(CONFIG_PATH, encoding="utf-8") as f:
        health_url = f"http://{yaml.safe_load(f)['lab']['web_ip']}/health"

    steps: Dict[str, float] = {}
    t_all = time.monotonic()

    def timed(name, fn):
        t0 = time.monotonic()
        fn()
        steps[name] = round(time.monotonic() - t0, 2)

    def rollback():
        res = gw.rollback()
        if not res.get("ok"):
            raise RuntimeError(f"reset: rollback lỗi: {res.get('error') or res}")

    timed("stop_traffic", stop_traffic)  # traffic sót từ episode trước làm nhiễm episode này
    timed("rollback", rollback)
    timed("conntrack_flush", lambda: _docker("exec", "saferl_gateway", "conntrack", "-F", what="conntrack -F"))
    timed("web_restart", lambda: _docker("restart", "saferl_web", what="restart saferl_web"))
    timed("web_ready", lambda: _wait_web_ready(health_url))
    # Sau cùng: restart web và probe cũng sinh gói, counter phải về 0 ngay trước khi episode bắt đầu.
    timed("counter_reset", lambda: _docker(
        "exec", "saferl_gateway", "nft", "reset", "counters", "table", "inet", "saferl_defense",
        what="nft reset counters"))
    steps["total"] = round(time.monotonic() - t_all, 2)
    return steps
