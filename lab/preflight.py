"""Kiểm gateway có forward được client -> web trước khi chạy lab.

Docker 29 chặn gói qua mạng `internal` khi br_netfilter bật (bridge-nf-call-iptables=1): lab vẫn lên nhưng
gateway không forward và counter đứng ở 0. Docker đặt lại giá trị về 1 mỗi lần dựng mạng, nên phải đặt 0 sau `up`.
"""
import subprocess
import time
from dataclasses import dataclass
from typing import Callable, List, Tuple

GATEWAY_CONTAINER = "saferl_gateway"
PROBER_CONTAINER = "saferl_prober"
HEALTH_URL = "http://10.10.2.10/health"
SYSCTL_PATH = "/proc/sys/net/bridge/bridge-nf-call-iptables"
RETRY_INTERVAL_S = 3
DEFAULT_DEADLINE_S = 60

Run = Callable[..., Tuple[int, str]]


class PreflightError(RuntimeError):
    pass


@dataclass
class PreflightResult:
    fixed: bool       # đã ghi bridge-nf-call-iptables=0
    sysctl: str       # "0", "1" hoặc "absent" (không nạp br_netfilter)


def _run(cmd: List[str], timeout: float = 30) -> Tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "không tìm thấy lệnh docker trong PATH"
    except subprocess.TimeoutExpired:
        return 124, f"quá {timeout}s: {' '.join(cmd[:4])}"
    return proc.returncode, (proc.stdout or proc.stderr).strip()


def _host_sh(run: Run, image: str, script: str, privileged: bool = False) -> Tuple[int, str]:
    """Chạy `sh -c script` ở netns của host VM (đọc/ghi sysctl của br_netfilter)."""
    cmd = ["docker", "run", "--rm", "--net=host"] + (["--privileged"] if privileged else [])
    return run(cmd + ["--entrypoint", "sh", image, "-c", script])


def read_sysctl(run: Run, image: str) -> str:
    rc, out = _host_sh(run, image, f"cat {SYSCTL_PATH} 2>/dev/null || echo absent")
    if rc != 0:
        raise PreflightError(f"không đọc được {SYSCTL_PATH} từ host VM: {out}")
    return out.strip().splitlines()[-1] if out.strip() else "absent"


def write_sysctl_off(run: Run, image: str) -> None:
    rc, out = _host_sh(run, image, f"echo 0 > {SYSCTL_PATH}", privileged=True)
    if rc != 0:
        raise PreflightError(f"không ghi được bridge-nf-call-iptables=0: {out}")


def probe_health(run: Run) -> str:
    """Mã HTTP của /health đi từ client_net qua gateway tới web; '000' nếu không tới được."""
    rc, out = run(["docker", "exec", PROBER_CONTAINER, "curl", "-s", "-o", "/dev/null", "-m", "4",
                   "-w", "%{http_code}", HEALTH_URL])
    return out.strip() if rc == 0 and out.strip() else "000"


def ensure_forwarding(run: Run = _run, fix: bool = True, deadline_s: float = DEFAULT_DEADLINE_S,
                      sleep: Callable[[float], None] = time.sleep,
                      now: Callable[[], float] = time.monotonic) -> PreflightResult:
    """fix=True: đặt bridge-nf-call-iptables=0 khi nó bằng 1. fix=False: chỉ kiểm. Thất bại thì PreflightError."""
    rc, image = run(["docker", "inspect", GATEWAY_CONTAINER, "--format", "{{.Config.Image}}"])
    if rc != 0 or not image:
        raise PreflightError(f"không đọc được container {GATEWAY_CONTAINER} (lab chưa lên?): {image}")
    start = now()
    fixed = False
    while True:
        value = read_sysctl(run, image)
        if value == "1" and fix:
            write_sysctl_off(run, image)
            fixed = True
            value = read_sysctl(run, image)
        code = probe_health(run)
        if code == "200":
            return PreflightResult(fixed=fixed, sysctl=value)
        if now() - start >= deadline_s:
            hint = ("chạy `python scripts/lab_up.py` để đặt lại" if value == "1" and not fix
                    else "kiểm `docker logs saferl_web` và `nft list ruleset` trên gateway")
            raise PreflightError(
                f"{HEALTH_URL} từ {PROBER_CONTAINER} qua gateway trả {code} (cần 200); "
                f"bridge-nf-call-iptables={value}; {hint}")
        sleep(RETRY_INTERVAL_S)
