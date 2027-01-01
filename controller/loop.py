"""Tiến trình controller: đọc lệnh từ host qua stdin, trả kết quả qua stdout, mỗi dòng một JSON.

Chạy trong container `saferl_controller` (10.10.99.10):  python -m controller.loop
  {"cmd":"init","policy":..,"use_shield":..,"rate_limit_pps":..,"policy_ttl":..,"model_path":..}  -> {"ok":true,"policy_version":..,"model":{..}|null,"decision_log":bool,"action_names":{..}}
  {"cmd":"step","step":n,"probe":{..},"attack_active":bool}                      -> {"ok":true,"rec":{..}}
  {"cmd":"close"}                                                                  -> {"ok":true}
Lỗi (dòng hỏng, lệnh lạ, chưa init, nhảy bước, gateway lỗi) trả {"ok":false,"error":..}, không đoán và không chạy tiếp bước đó.
Host im quá --idle-timeout giây (host chết giữa episode): rollback rule trên gateway rồi thoát mã 3.
Host đóng stdin mà chưa gửi close (Ctrl-C, crash): cũng rollback rồi thoát êm.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from typing import Any, Callable, Dict, Optional, TextIO

from controller.agent import EpisodeController
from lab.gateway_http import DEFAULT_URL, HttpGatewayClient

IDLE_EXIT_CODE = 3


def _reply(out: TextIO, payload: Dict[str, Any]) -> None:
    out.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
    out.flush()


def serve(stdin: TextIO, stdout: TextIO, gateway, kick: Callable[[], None] = lambda: None) -> None:
    ctl: Optional[EpisodeController] = None
    last_step = 0
    closed = False
    try:
        for line in iter(stdin.readline, ""):
            kick()
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
                cmd = msg["cmd"]
            except (ValueError, KeyError, TypeError) as exc:
                _reply(stdout, {"ok": False, "error": f"dòng lệnh hỏng: {exc!r}"})
                continue
            try:
                if cmd == "init":
                    if ctl is not None:
                        raise RuntimeError("đã init rồi")
                    ctl = EpisodeController(gateway, policy_name=msg["policy"], use_shield=bool(msg["use_shield"]),
                                            rate_limit_pps=int(msg["rate_limit_pps"]), policy_ttl=msg.get("policy_ttl"),
                                            model_path=msg.get("model_path"))
                    _reply(stdout, {"ok": True, "policy_version": ctl.policy_version, "model": ctl.model_info,
                                    "decision_log": ctl.logs_decisions,
                                    "action_names": {str(k): v for k, v in ctl.action_names.items()}})
                elif cmd == "step":
                    if ctl is None:
                        raise RuntimeError("chưa init")
                    n = msg["step"]
                    if n != last_step + 1:
                        raise RuntimeError(f"bước {n!r} không nối tiếp bước {last_step}")
                    rec = ctl.step(n, dict(msg["probe"]), bool(msg["attack_active"]))
                    last_step = n
                    _reply(stdout, {"ok": True, "rec": rec})
                elif cmd == "close":
                    closed = True
                    _reply(stdout, {"ok": True})
                    return
                else:
                    raise RuntimeError(f"lệnh lạ: {cmd!r}")
            except Exception as exc:  # noqa: BLE001 - mọi lỗi báo về host, không chạy tiếp bước hỏng
                _reply(stdout, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    finally:
        if ctl is not None:
            try:
                ctl.close()
            finally:
                if not closed:
                    _rollback_after_host_loss(gateway)


def _rollback_after_host_loss(gateway) -> None:
    try:
        gateway.rollback()
        print("host đóng kênh không qua close: đã rollback rule trên gateway", file=sys.stderr, flush=True)
    except Exception as exc:  # noqa: BLE001 - đang dọn: không che nguyên nhân thoát
        print(f"host đóng kênh không qua close và rollback lỗi: {exc!r}", file=sys.stderr, flush=True)


class Watchdog:
    """Gọi on_timeout nếu quá `timeout` giây không có lệnh từ host."""

    def __init__(self, timeout: float, on_timeout: Callable[[], None]) -> None:
        self.timeout, self.on_timeout = timeout, on_timeout
        self._timer: Optional[threading.Timer] = None
        self._lock = threading.Lock()

    def kick(self) -> None:
        if self.timeout <= 0:
            return
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(self.timeout, self.on_timeout)
            self._timer.daemon = True
            self._timer.start()

    def stop(self) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()


def main(argv=None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Vòng quyết định của controller (agent + shield)")
    parser.add_argument("--gateway-url", default=os.environ.get("GATEWAY_URL", DEFAULT_URL))
    parser.add_argument("--idle-timeout", type=float, default=60.0,
                        help="giây không có lệnh từ host thì rollback và thoát (0 = tắt)")
    args = parser.parse_args(argv)

    gateway = HttpGatewayClient(args.gateway_url)

    def on_idle() -> None:
        try:
            gateway.rollback()
            print("host im quá hạn: đã rollback rule trên gateway", file=sys.stderr, flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"host im quá hạn và rollback lỗi: {exc!r}", file=sys.stderr, flush=True)
        os._exit(IDLE_EXIT_CODE)

    dog = Watchdog(args.idle_timeout, on_idle)
    dog.kick()
    try:
        serve(sys.stdin, sys.stdout, gateway, kick=dog.kick)
    finally:
        dog.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
