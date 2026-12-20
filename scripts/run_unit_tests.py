"""Chạy toàn bộ unit test và ghi log vào logs/unit_test_log.txt (sản phẩm "Log Unit Test pass 100%").

Cách dùng (từ thư mục gốc dự án):   python scripts/run_unit_tests.py
Mã thoát: 0 nếu tất cả test pass, khác 0 nếu có test lỗi.
"""
import datetime
import os
import platform
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from shield.config import Policy  # noqa: E402


def main() -> int:
    policy = Policy.from_file(os.path.join(ROOT, "config", "policy.yaml"))
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    log_path = os.path.join(ROOT, "logs", "unit_test_log.txt")

    cmd = [sys.executable, "-m", "pytest", "-v", "--tb=short", "-p", "no:cacheprovider"]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)

    header = [
        "=" * 78,
        "UNIT TEST LOG - Runtime Action Shield (SafeRL-Shield)",
        f"Thời điểm chạy : {datetime.datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Python         : {platform.python_version()} ({platform.system()})",
        f"policy.yaml    : version={policy.version}  policy_version(hash)={policy.policy_version}",
        f"Lệnh           : {' '.join(cmd[1:])}",
        "Kế hoạch       : /24->/32 (test_unit_subnet24_to_32), 10m->60s (test_unit_10min_to_60s),",
        "                 isolate DENY (test_unit_isolate_web_deny)",
        "=" * 78,
        "",
    ]
    result = "PASS 100%" if proc.returncode == 0 else f"FAIL (mã thoát {proc.returncode})"
    footer = ["", "=" * 78, f"KẾT QUẢ: {result}", "=" * 78, ""]

    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(header) + proc.stdout + (("\n[stderr]\n" + proc.stderr) if proc.stderr.strip() else "") + "\n".join(footer))

    print(proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "(không có output)")
    print(f"KẾT QUẢ: {result}")
    print(f"Đã ghi log: {log_path}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
