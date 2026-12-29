"""Dựng lab bằng docker-compose.yml gốc (mạng `internal`) và bảo đảm gateway forward được.

Dùng:  python scripts/lab_up.py            # up -d --build, đặt bridge-nf-call-iptables=0 nếu cần, kiểm /health
       python scripts/lab_up.py --check    # chỉ kiểm, không up, không đổi gì trên host VM
Mã thoát: 0 = lab forward được; 1 = kiểm thất bại; 2 = docker compose lỗi.
Nếu lab đang chạy bằng docker-compose.desktop.yml (mạng không internal), `docker compose down` trước rồi chạy lại.
"""
import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lab import preflight  # noqa: E402


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Dựng lab và kiểm gateway forward được")
    parser.add_argument("--check", action="store_true", help="chỉ kiểm, không dựng và không đổi sysctl")
    parser.add_argument("--no-build", action="store_true", help="bỏ --build khi up")
    parser.add_argument("--deadline", type=float, default=preflight.DEFAULT_DEADLINE_S, help="giây chờ web lên")
    args = parser.parse_args(argv)

    if not args.check:
        cmd = ["docker", "compose", "-f", "docker-compose.yml", "up", "-d"] + ([] if args.no_build else ["--build"])
        if subprocess.run(cmd, cwd=ROOT).returncode != 0:
            print("docker compose up lỗi (mạng cũ khác cấu hình? thử `docker compose down` rồi chạy lại)", file=sys.stderr)
            return 2
    try:
        result = preflight.ensure_forwarding(fix=not args.check, deadline_s=args.deadline)
    except preflight.PreflightError as exc:
        print(f"LAB CHƯA SẴN SÀNG: {exc}", file=sys.stderr)
        return 1
    note = "đã đặt bridge-nf-call-iptables=0" if result.fixed else f"bridge-nf-call-iptables={result.sysctl}"
    print(f"OK: gateway forward được ({note}); Docker đặt lại giá trị này khi dựng mạng, chạy lại script nếu `up` lại.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
