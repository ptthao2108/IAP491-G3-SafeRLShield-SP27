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
# Socket orphan bị rule block giữ ở CLOSING/LAST-ACK/FIN-WAIT rồi phát gói muộn (đo ~20s sau khi tấn công kết thúc);
# FIN-WAIT-2 orphan tối đa tcp_fin_timeout = 60s, nên chờ 90s.
SOCKETS_QUIET_TIMEOUT_S = 90.0
SOCKET_POLL_S = 1.0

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

# In số socket TCP còn có thể phát gói (ESTAB, SYN-SENT/RECV, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK, CLOSING);
# LISTEN, TIME-WAIT, CLOSE thì không. Thiếu /proc/net/tcp thì lỗi, không coi là yên.
_SOCKETS_SRC = """
import sys
BUSY = {"01", "02", "03", "04", "05", "08", "09", "0B"}
paths = sys.argv[1:] or ["/proc/net/tcp", "/proc/net/tcp6"]
n = 0
for i, path in enumerate(paths):
    try:
        f = open(path)
    except OSError:
        if i == 0:
            raise
        continue
    with f:
        next(f, None)
        for line in f:
            fields = line.split()
            if len(fields) > 3 and fields[3].upper() in BUSY:
                n += 1
print(n)
"""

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


def _busy_sockets(container: str) -> int:
    try:
        probe = subprocess.run(["docker", "exec", container, "python3", "-c", _SOCKETS_SRC],
                               capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"reset: đọc socket ở {container} quá 30s") from None
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"reset: đọc socket ở {container} lỗi: {detail or f'exit {probe.returncode}'}")
    text = probe.stdout.decode("utf-8", "replace").strip()
    if not text.isdigit():
        raise RuntimeError(f"reset: socket ở {container} trả về không đọc được: {text!r}")
    return int(text)


def wait_sockets_quiet() -> None:
    """Chờ tới khi các container sinh traffic không còn socket TCP có thể phát gói; hết hạn thì raise."""
    deadline = time.monotonic() + SOCKETS_QUIET_TIMEOUT_S
    while True:
        busy = {c: n for c in TRAFFIC if (n := _busy_sockets(c))}
        if not busy:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"reset: socket còn mở sau {SOCKETS_QUIET_TIMEOUT_S:.0f}s: {busy}")
        time.sleep(SOCKET_POLL_S)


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
    """Dừng traffic sót, gỡ rule, chờ socket sót yên, xóa conntrack, restart web, chờ web trả lời qua prober, xóa counter. Trả giây từng bước."""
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
    # Sau rollback để socket orphan hoàn tất qua gateway (conntrack còn); socket sót phát gói vào episode sau thì
    # policy thấy "tấn công" ở bước 1 và rate-limit nhầm.
    timed("sockets_quiet", wait_sockets_quiet)
    timed("conntrack_flush", lambda: _docker("exec", "saferl_gateway", "conntrack", "-F", what="conntrack -F"))
    timed("web_restart", lambda: _docker("restart", "saferl_web", what="restart saferl_web"))
    timed("web_ready", lambda: _wait_web_ready(health_url))
    # Sau cùng: restart web và probe cũng sinh gói, counter phải về 0 ngay trước khi episode bắt đầu.
    timed("counter_reset", lambda: _docker(
        "exec", "saferl_gateway", "nft", "reset", "counters", "table", "inet", "saferl_defense",
        what="nft reset counters"))
    steps["total"] = round(time.monotonic() - t_all, 2)
    return steps
