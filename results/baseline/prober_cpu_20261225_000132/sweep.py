"""Do CPU cho saferl_prober. Tieu chi chot truoc khi do: muc thap nhat ma ca 2 vong,
ca hai kieu probe deu co 0 chu ky bi bop va 0 mau > 50ms. Chi goi GET /health."""
import json, subprocess
from lab import runner
from scripts import baseline

url, limit = runner.load_probe_config()
runner.PROBE_SRC = "\n".join(l for l in runner.PROBE_SRC.splitlines() if not l.startswith("time.sleep"))
assert "time.sleep" not in runner.PROBE_SRC

def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf-8", check=True, **k).stdout

def throttled():
    return int(dict(l.split() for l in sh("docker", "exec", "saferl_prober", "cat", "/sys/fs/cgroup/cpu.stat").splitlines())["nr_throttled"])

def one_shot():
    return [runner.read_probe(runner.start_probe(url, limit), limit)["health_latency_ms"] for _ in range(20)]

def long_running():
    out = sh("docker", "exec", "-i", "saferl_prober", "python3", "-", "10", url, str(baseline.PROBE_INTERVAL_S), "5",
             input=baseline.PROBE_SRC)
    return [json.loads(l)["ms"] for l in out.splitlines() if l]

try:
    for rnd in (1, 2):
        for cpus in ("0.25", "0.35", "0.5", "0.75", "1.0"):
            sh("docker", "update", "--cpus", cpus, "saferl_prober")
            for name, fn in (("runner  ", one_shot), ("baseline", long_running)):
                before = throttled(); ms = fn()
                print(f"vong {rnd} cpu {cpus:4s} {name} n={len(ms):2d} >50ms={sum(m > 50 for m in ms):2d} "
                      f"median={sorted(ms)[len(ms)//2]:6.1f} max={max(ms):6.1f} bi_bop={throttled() - before}", flush=True)
finally:
    sh("docker", "update", "--cpus", "0.25", "saferl_prober")
