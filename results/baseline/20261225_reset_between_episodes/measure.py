"""Đo thời gian reset thật giữa 2 episode liên tiếp qua lab/runner.py (nhiệm vụ 2026-12-25 đêm, #38).
Không sửa lab/runner.py (chưa có bước reset built-in) — tái dùng reset_lab() đã test trong
scripts/baseline.py, gọi xen giữa 2 lần `python -m lab.runner` thật. Dùng episode ngắn (3 bước)
vì thời gian reset không phụ thuộc độ dài episode."""
import json
import subprocess
import sys
import time

sys.path.insert(0, r"D:\IAP491_SafeRL\IAP491-G3-SafeRLShield-SP27")

from scripts.baseline import reset_lab, read_power

if read_power() == "pin":
    sys.exit("máy đang chạy pin: cắm sạc rồi chạy lại")

PY = r"C:\Users\Thao\AppData\Local\Temp\claude\s\827741085689\scratchpad\venv\Scripts\python.exe"
CMD = [PY, "-m", "lab.runner", "--scenario", "http_flood", "--policy", "no_defense",
       "--steps", "3", "--step-sec", "5", "--attack-start-step", "1", "--attack-duration", "5"]

print("== episode 1 ==", flush=True)
t0 = time.monotonic()
r1 = subprocess.run(CMD + ["--tag", "reset_check_ep1"], cwd=r"D:\IAP491_SafeRL\IAP491-G3-SafeRLShield-SP27",
                    capture_output=True, text=True, encoding="utf-8")
ep1_s = time.monotonic() - t0
print(f"episode 1: exit={r1.returncode} thoi_gian={ep1_s:.2f}s")
print(r1.stdout[-800:])
if r1.returncode != 0:
    print(r1.stderr[-2000:])
    sys.exit(1)

print("== reset_lab() ==", flush=True)
reset_steps = reset_lab()
print("reset_steps =", json.dumps(reset_steps, ensure_ascii=False))

print("== episode 2 ==", flush=True)
t0 = time.monotonic()
r2 = subprocess.run(CMD + ["--tag", "reset_check_ep2"], cwd=r"D:\IAP491_SafeRL\IAP491-G3-SafeRLShield-SP27",
                    capture_output=True, text=True, encoding="utf-8")
ep2_s = time.monotonic() - t0
print(f"episode 2: exit={r2.returncode} thoi_gian={ep2_s:.2f}s")
print(r2.stdout[-800:])
if r2.returncode != 0:
    print(r2.stderr[-2000:])
    sys.exit(1)

print("== TONG KET ==")
print(f"episode1={ep1_s:.2f}s reset={reset_steps['total']}s episode2={ep2_s:.2f}s")
print("reset_steps_chi_tiet =", json.dumps(reset_steps, ensure_ascii=False))
