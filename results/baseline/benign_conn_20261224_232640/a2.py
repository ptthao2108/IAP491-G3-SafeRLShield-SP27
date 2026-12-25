import argparse, sys
sys.path.insert(0, sys.argv[1]); sys.stdout.reconfigure(encoding="utf-8")
from scripts import baseline
a = argparse.Namespace(window=30, warmup=10, attack_warmup=5, dt=5.0, users=5, syn_rate=50,
                       http_concurrency=200, ports="1-10")
print("nguồn điện:", baseline.read_power())
for i in (1, 2, 3):
    r = baseline.run_phase("benign", a, sys.argv[2], f"a2_{i}")
    for h in ("benign1", "benign2"):
        nc, req = r["hosts"][h]["new_conn_rate"]["mean"], r["benign_window"][h]["requests"]
        conns = nc * a.window
        print(f"lượt {i} {h}: kết nối mới/s={nc} | request={req} ({req / a.window:.1f}/s) | request/kết nối={req / conns:.1f}")
    print(f"lượt {i}: valid={r['valid']} availability={r['probes']['availability']} benign_good={r['benign_good']} "
          f"p95={[r['benign_window'][h]['p95_ms'] for h in ('benign1', 'benign2')]}")
