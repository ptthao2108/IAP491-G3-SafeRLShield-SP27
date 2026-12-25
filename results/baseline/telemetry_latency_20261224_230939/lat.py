import ctypes, json, subprocess, sys, time

class Power(ctypes.Structure):
    _fields_ = [("ac", ctypes.c_byte), ("rest", ctypes.c_byte * 11)]

def on_ac():
    p = Power()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(p))
    return p.ac == 1

rows = []
for _ in range(40):
    before = on_ac()
    out = subprocess.run(["docker", "exec", "saferl_gateway", "curl", "-s", "-m", "10", "http://127.0.0.1:8000/telemetry"],
                         capture_output=True, text=True).stdout
    t = json.loads(out)
    rows.append((t["web"]["health_latency_ms"], t["collect_ms"], before and on_ac()))
    time.sleep(1)
json.dump(rows, open(sys.argv[1], "w"))
