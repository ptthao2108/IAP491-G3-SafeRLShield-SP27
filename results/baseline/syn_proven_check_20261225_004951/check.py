"""Gia thuyet: khi tat SYN cookies, web van nhan SYN cua may da tung ket noi (co trong tcp_metrics).
Kiem: cho flood chay, probe, roi xoa tcp_metrics tren web va probe lai. Chi doi dung mot thu do."""
import subprocess, time
from lab import runner
from scripts import baseline

url, limit = runner.load_probe_config()

def probe(label):
    known = "10.10.1.30" in baseline.dexec("web", "ip", "tcp_metrics", "show")[1]
    p = runner.read_probe(runner.start_probe(url, limit), limit)
    print(f"{label:34s} web_nho_prober={known!s:5s} probe_ok={p['health_ok']} ms={p['health_latency_ms']}", flush=True)

baseline.reset_lab()
probe("truoc khi flood (ket noi dau tien)")
atk = subprocess.Popen(["docker", "exec", "saferl_attacker1", "python3", "-u", "/app/attack_runner.py", "--type", "syn_flood",
                        "--duration", "40", "--rate", "500", "--target", baseline.WEB], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(5)
    for i in (1, 2, 3):
        probe(f"dang flood, con tri nho, lan {i}")
    for i in (1, 2, 3):
        baseline.must(baseline.dexec("web", "ip", "tcp_metrics", "flush", "all"))
        probe(f"dang flood, DA XOA tri nho, lan {i}")
finally:
    print("attack ma thoat", atk.wait(timeout=60))
