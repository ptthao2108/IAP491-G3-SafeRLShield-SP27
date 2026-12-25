"""Thu 1 luot SYN flood ngan: chan RST co lam web giu ket noi do dang khong, va SYN cookies co lam no vo hai khong."""
import subprocess, time
from lab import runner
from scripts import baseline

url, limit = runner.load_probe_config()

def web_state():
    tcp = baseline.must(baseline.dexec("web", "cat", "/proc/net/tcp")).splitlines()[1:]
    half = sum(1 for l in tcp if l.split()[3] == "03")
    lines = baseline.must(baseline.dexec("web", "cat", "/proc/net/netstat")).splitlines()
    k, v = (l.split() for l in lines if l.startswith("TcpExt:"))
    ext = dict(zip(k[1:], v[1:]))
    return half, int(ext["SyncookiesSent"]), int(ext["ListenDrops"])

def line(t):
    half, cookies, drops = web_state()
    c = baseline.read_counters()
    p = runner.read_probe(runner.start_probe(url, limit), limit)
    print(f"t={t:4.1f}s do_dang={half:5d} syncookies={cookies:6d} listen_drops={drops:5d} "
          f"attacker_goi={c['ip_21_tot']:6d} attacker_syn={c['ip_21_syn']:6d} probe_ok={p['health_ok']} ms={p['health_latency_ms']}", flush=True)

print("reset:", baseline.reset_lab(), "| nguon:", baseline.read_power(), flush=True)
line(0)
atk = subprocess.Popen(["docker", "exec", "saferl_attacker1", "python3", "-u", "/app/attack_runner.py",
                        "--type", "syn_flood", "--duration", "20", "--rate", "500", "--target", baseline.WEB],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
start = time.monotonic()
try:
    while atk.poll() is None:
        time.sleep(1.5)
        line(time.monotonic() - start)
finally:
    out = atk.communicate(timeout=60)[0]
    print(out.strip(), "| ma thoat", atk.returncode)
    left = baseline.dexec("attacker1", "nft", "list", "tables")[1].strip()
    print("table con lai trong attacker1:", left or "khong co")
