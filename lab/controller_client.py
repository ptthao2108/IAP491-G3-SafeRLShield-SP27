"""Phía host của kênh tới tiến trình controller (controller/loop.py): một tiến trình mở một lần cho cả episode.

Cùng giao diện với `controller.agent.EpisodeController` (step, close, policy_version, action_names) nên runner dùng
được cả hai. Mọi lỗi kênh (tiến trình chết, im quá hạn, controller báo lỗi) là RuntimeError: runner huỷ episode.
"""
from __future__ import annotations

import collections
import json
import queue
import subprocess
import threading
from typing import Any, Callable, Dict, List, Optional

from lab.reset import _KILL_SRC, SOCKETS_QUIET_TIMEOUT_S, WEB_READY_TIMEOUT_S

CONTAINER = "saferl_controller"
# Host im lặng dài nhất giữa init và bước 1: reset chậm nhất + sleep(6) khởi động Locust + chờ hạn bước 1 (5s) + dư 60s cho lệnh docker.
IDLE_TIMEOUT_S = SOCKETS_QUIET_TIMEOUT_S + WEB_READY_TIMEOUT_S + 6.0 + 5.0 + 60.0
CONTAINER_CMD = ["docker", "exec", "-i", CONTAINER, "python", "-m", "controller.loop",
                 "--idle-timeout", str(IDLE_TIMEOUT_S)]


def kill_in_container() -> None:
    """`kill` ở host chỉ dừng `docker exec`, tiến trình trong container vẫn chạy nốt bước rồi có thể rollback nhầm episode sau."""
    try:
        subprocess.run(["docker", "exec", CONTAINER, "python", "-c", _KILL_SRC, "controller.loop"],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass  # đang dọn: tiến trình trong container sẽ tự thoát khi thấy stdin đóng


class RemoteController:
    def __init__(self, cmd: Optional[List[str]] = None, *, env=None, cwd=None, policy_name: str, use_shield: bool,
                 rate_limit_pps: int, policy_ttl: Optional[int] = None, model_path: Optional[str] = None,
                 step_timeout: float = 30.0,
                 init_timeout: float = 60.0, kill_remote: Optional[Callable[[], None]] = None) -> None:
        self.step_timeout = step_timeout
        # cmd tùy chỉnh (test, chạy tiến trình cục bộ) thì không có container để dọn
        self._kill_remote = kill_remote or (kill_in_container if cmd is None else (lambda: None))
        self._proc = subprocess.Popen(cmd or CONTAINER_CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1, env=env, cwd=cwd)
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_tail = collections.deque(maxlen=10)
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        self._closed = False
        try:
            resp = self._request({"cmd": "init", "policy": policy_name, "use_shield": use_shield,
                                  "rate_limit_pps": rate_limit_pps, "policy_ttl": policy_ttl,
                                  "model_path": model_path}, init_timeout)
        except BaseException:
            self.close()
            raise
        self.policy_version: Optional[str] = resp.get("policy_version")
        self.model_info: Optional[Dict[str, Any]] = resp.get("model")
        self.logs_decisions: bool = bool(resp["decision_log"])
        self.action_names: Dict[int, str] = {int(k): v for k, v in resp.get("action_names", {}).items()}

    def _pump_stdout(self) -> None:
        for line in self._proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _pump_stderr(self) -> None:
        for line in self._proc.stderr:
            self._stderr_tail.append(line.rstrip())

    def _dead(self, why: str) -> RuntimeError:
        code = self._proc.poll()
        tail = " | ".join(self._stderr_tail)
        return RuntimeError(f"controller {why} (mã thoát {code}){': ' + tail if tail else ''}")

    def _request(self, msg: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        try:
            self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
            self._proc.stdin.flush()
        except (OSError, ValueError):
            raise self._dead("đã dừng, không gửi được lệnh") from None
        try:
            line = self._lines.get(timeout=timeout)
        except queue.Empty:
            self._kill()
            raise RuntimeError(f"controller không trả lời quá {timeout}s: đã dừng tiến trình") from None
        if line is None:
            self._proc.wait()
            raise self._dead("đã thoát giữa chừng")
        try:
            resp = json.loads(line)
        except ValueError:
            raise RuntimeError(f"controller trả dòng không phải JSON: {line[:80]!r}") from None
        if not resp.get("ok"):
            raise RuntimeError(f"controller báo lỗi: {resp.get('error')}")
        return resp

    def _kill(self) -> None:
        self._proc.kill()
        self._proc.wait()
        self._kill_remote()

    def step(self, step: int, probe: Dict[str, Any], attack_active: bool) -> Dict[str, Any]:
        return self._request({"cmd": "step", "step": step, "probe": probe, "attack_active": bool(attack_active)},
                             self.step_timeout)["rec"]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._proc.poll() is None:
            try:
                self._request({"cmd": "close"}, 5.0)
            except Exception:  # noqa: BLE001 - đang dọn: tiến trình sẽ bị dừng ngay bên dưới
                pass
        if self._proc.poll() is None:
            self._kill()
        self._proc.wait()
        for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            try:
                stream.close()
            except Exception:  # noqa: BLE001
                pass
