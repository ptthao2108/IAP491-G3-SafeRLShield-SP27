"""Muc B (cum 1): 3 vong xen ke. Moi vong: idle, benign, HTTP 100/200/400, port scan, SYN 500; roi SYN 2000 va toi da.
Ghi index.txt: tung lan goi scripts.baseline -> thu muc ket qua, ma thoat, va SYN cookies web da phat (neu la SYN)."""
import os, re, subprocess, sys, time

OUT = os.path.dirname(os.path.abspath(__file__))
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}

def note(line):
    print(line, flush=True)
    with open(os.path.join(OUT, "index.txt"), "a", encoding="utf-8") as f:
        f.write(line + "\n")

def cookies():
    text = subprocess.run(["docker", "exec", "saferl_web", "cat", "/proc/net/netstat"], capture_output=True, text=True).stdout
    k, v = (l.split() for l in text.splitlines() if l.startswith("TcpExt:"))
    ext = dict(zip(k[1:], v[1:]))
    return f"syncookies_sent={ext['SyncookiesSent']} listen_drops={ext['ListenDrops']}"

def run(label, *args, syn=False):
    start = time.strftime("%H:%M:%S")
    p = subprocess.run([sys.executable, "-m", "scripts.baseline", *args], capture_output=True, env=ENV)
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    with open(os.path.join(OUT, f"{label}.log"), "w", encoding="utf-8") as f:
        f.write(out)
    dirs = re.findall(r"Đã ghi (.+)", out)
    where = os.path.relpath(dirs[-1].strip()) if dirs else "KHONG CO THU MUC"
    note(f"{start} {label} ma_thoat={p.returncode} {where} {cookies() if syn else ''}".rstrip())

run("check_reset", "--phases", "check,reset")
for r in (1, 2, 3):
    run(f"vong{r}_chinh", "--phases", "idle,benign,http_flood,port_scan,syn_flood",
        "--http-concurrency", "100,200,400", "--syn-rate", "500", syn=True)
    run(f"vong{r}_syn2000", "--phases", "syn_flood", "--syn-rate", "2000", syn=True)
    run(f"vong{r}_synmax", "--phases", "syn_flood", "--syn-rate", "1000000", syn=True)
note("XONG")
