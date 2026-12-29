import json, subprocess, time, urllib.request
def t(fn):
    a = time.perf_counter()
    try: fn()
    except Exception as e: return round((time.perf_counter()-a)*1000, 1), type(e).__name__
    return round((time.perf_counter()-a)*1000, 1), "ok"
def run(cmd): subprocess.run(cmd, capture_output=True, timeout=10)
def url(u): urllib.request.urlopen(u, timeout=4).read()
end = time.time() + 38
while time.time() < end:
    row = {"t": round(time.time() % 1000, 1),
           "conntrack": t(lambda: run(["conntrack", "-L"])),
           "nft_counters": t(lambda: run(["nft", "-j", "list", "counters"])),
           "metrics": t(lambda: url("http://10.10.99.3/metrics")),
           "health": t(lambda: url("http://10.10.2.10/health"))}
    print(json.dumps(row), flush=True)
    time.sleep(0.4)
