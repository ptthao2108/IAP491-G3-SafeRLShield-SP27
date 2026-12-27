import subprocess, time, json, sys
sys.path.insert(0, ".")
from lab.gateway_client import GatewayClient
gw = GatewayClient()
ATT, TGT = "10.10.1.21", "10.10.2.10"
CAP = 180

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def chain():
    return sh("docker exec saferl_gateway nft list chain inet saferl_defense forward").stdout

busy = sh("pgrep -fa '[l]ab\.runner|[a]ttack_runner|[l]ocust'").stdout.strip()
print("tiến trình lab đang chạy:", busy or "không"); 
if busy: sys.exit("dừng: có tiến trình lab")
print("chain forward trước:", "rỗng" if "drop" not in chain() and "limit" not in chain() else chain())

def scan(extra):
    cmd = ["docker", "exec", "saferl_attacker1", "nmap", "-sS", "-T4", "-Pn", "-p", "1-1000", *extra, TGT]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=CAP)
        dt = time.monotonic() - t0
        lines = [l for l in p.stdout.splitlines() if "Not shown" in l or "filtered" in l or "scanned in" in l or "up" in l.lower()]
        return {"extra": extra, "s": round(dt, 1), "rc": p.returncode, "ghi_chu": lines[-3:]}
    except subprocess.TimeoutExpired:
        sh("docker exec saferl_attacker1 pkill nmap")
        return {"extra": extra, "s": f">{CAP}", "rc": "timeout", "ghi_chu": []}

res = {"khong_chan": [scan([])]}
print(json.dumps(res["khong_chan"][0], ensure_ascii=False), flush=True)
r = gw.enforce("block_ip", ATT, ttl=600)
print("block:", {k: r.get(k) for k in ("ok", "action", "target", "ttl", "error")}, flush=True)
try:
    time.sleep(1)
    for name, extra in (("bi_chan_khong_timeout", []), ("bi_chan_host_timeout_10s", ["--host-timeout", "10s"])):
        res[name] = []
        for i in range(3):
            x = scan(extra); res[name].append(x)
            print(name, i + 1, json.dumps(x, ensure_ascii=False), flush=True)
finally:
    u = gw.enforce("block_ip", ATT, ttl=1) if False else gw.enforce("unblock", ATT)
    print("unblock:", {k: u.get(k) for k in ("ok", "action", "message", "error")})
    sh("docker exec saferl_attacker1 pkill nmap")
    print("chain forward sau:", chain().replace("\n", " "))
json.dump(res, open("/home/<user>/nmap_timing_result.json", "w"), ensure_ascii=False, indent=1)
