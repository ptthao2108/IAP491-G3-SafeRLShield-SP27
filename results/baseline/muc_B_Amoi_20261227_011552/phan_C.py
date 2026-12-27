"""Muc C: so lieu theo tung buoc 5s tu du lieu tho cua muc B (index.txt tro toi tung thu muc).
Chi tinh va in; khong chon nguong. PPS_MAX/CONN_MAX theo SPEC §5 (10000/5000) de xem do tach sau chuan hoa."""
import glob, json, math, os, re

OUT = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(OUT)))
PPS_MAX, CONN_MAX = 10000, 5000
norm = lambda x, m: min(1.0, math.log1p(x) / math.log1p(m))

series = {}   # (nhom, host) -> {"tot": [...], "syn": [...]}  moi phan tu la 1 buoc 5s
for line in open(os.path.join(OUT, "index.txt"), encoding="utf-8"):
    m = re.match(r"\S+ (\S+) ma_thoat=0 (\S+)", line)
    if not m or m[1] == "check_reset":
        continue
    label, folder = m[1], os.path.join(ROOT, m[2].replace("\\", "/"))
    for f in glob.glob(folder + "/*.json"):
        key = os.path.basename(f)[:-5]
        if key == "summary":
            continue
        group = {"vong1_syn2000": "syn_2000", "vong2_syn2000": "syn_2000", "vong3_syn2000": "syn_2000",
                 "vong1_synmax": "syn_max", "vong2_synmax": "syn_max", "vong3_synmax": "syn_max"}.get(label)
        group = group or ("syn_500" if key == "syn_flood" else key)
        for s in json.load(open(f, encoding="utf-8"))["samples"]:
            for host in ("11", "12", "21"):
                for kind in ("tot", "syn"):
                    v = s["pps"].get(f"ip_{host}_{kind}")
                    if v is not None:
                        series.setdefault((group, host), {}).setdefault(kind, []).append(v)

def row(group, host):
    d = series[(group, host)]
    return d["tot"], d["syn"]

print("Moi so la 1 buoc 5s cua 1 host, gop ca 3 vong. pkt = goi/s, conn = SYN toi web/s (new_conn_rate)")
print(f"{'nhom':16s} {'host':6s} {'n':>3} {'pkt min':>9} {'pkt max':>9} {'conn min':>9} {'conn max':>9}")
for g in ("idle", "benign", "port_scan", "syn_500", "syn_2000", "http_flood_c100", "http_flood_c200", "http_flood_c400"):
    for h in (("11", "12") if g in ("idle", "benign") else ("21",)):
        if (g, h) in series:
            t, c = row(g, h)
            print(f"{g:16s} {'ip_'+h:6s} {len(t):3d} {min(t):9.1f} {max(t):9.1f} {min(c):9.1f} {max(c):9.1f}")

b_t = [x for h in ("11", "12") for x in row("benign", h)[0]]
b_c = [x for h in ("11", "12") for x in row("benign", h)[1]]
print(f"\nbenign moi buoc: pkt max {max(b_t):.1f}, conn max {max(b_c):.1f}  -> chuan hoa (PPS_MAX={PPS_MAX}, CONN_MAX={CONN_MAX}): "
      f"pkt {norm(max(b_t), PPS_MAX):.3f}, conn {norm(max(b_c), CONN_MAX):.3f}")
print("attacker1, buoc yeu nhat cua tung loai (chuan hoa):")
for g in ("port_scan", "syn_500", "http_flood_c100", "http_flood_c200", "http_flood_c400"):
    t, c = row(g, "21")
    print(f"  {g:16s} pkt min {min(t):8.1f} -> {norm(min(t), PPS_MAX):.3f} | conn min {min(c):8.1f} -> {norm(min(c), CONN_MAX):.3f}")

print("\nSo buoc vuot nguong event cua SPEC (pkt > 1000 hoac conn > 100/s), tren tong so buoc:")
for g in ("benign", "port_scan", "syn_500", "syn_2000", "http_flood_c100", "http_flood_c200", "http_flood_c400"):
    for h in (("11", "12") if g == "benign" else ("21",)):
        t, c = row(g, h)
        over = sum(1 for a, b in zip(t, c) if a > 1000 or b > 100)
        print(f"  {g:16s} ip_{h}: {over}/{len(t)}")

# ---- so lieu cho khoi `measured` cua config/experiment.yaml (moi so la khoang [nho nhat, lon nhat] cua 3 vong) ----
print("\n== measured ==")
runs = {}
for line in open(os.path.join(OUT, "index.txt"), encoding="utf-8"):
    m = re.match(r"\S+ (\S+) ma_thoat=0 (\S+)", line)
    if not m or m[1] == "check_reset":
        continue
    s = json.load(open(os.path.join(ROOT, m[2].replace("\\", "/"), "summary.json"), encoding="utf-8"))
    for key, v in s.items():
        if isinstance(v, dict) and "valid" in v:
            g = {"vong1_syn2000": "syn_2000", "vong2_syn2000": "syn_2000", "vong3_syn2000": "syn_2000",
                 "vong1_synmax": "syn_max", "vong2_synmax": "syn_max", "vong3_synmax": "syn_max"}.get(m[1])
            runs.setdefault(g or ("syn_500" if key == "syn_flood" else key), []).append(v)

def rg(xs, d=2):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"
    return f"[{min(xs):.{d}f}, {max(xs):.{d}f}]"

for g in ("idle", "benign", "port_scan", "syn_500", "syn_2000", "syn_max", "http_flood_c100", "http_flood_c200", "http_flood_c400"):
    v = runs[g]
    host = lambda h, k, f: [x["hosts"][h][k][f] for x in v]
    print(f"{g:16s} n={len(v)} avail {rg([x['probes']['availability'] for x in v], 3)} probe_p95 {rg([x['probes']['latency_p95_ms'] for x in v])}"
          f" | benign p95 {rg([h['p95_ms'] for x in v for h in x['benign_window'].values() if h], 1)}"
          f" | atk pkt mean {rg(host('attacker1', 'pkt_rate', 'mean'), 1)} conn mean {rg(host('attacker1', 'new_conn_rate', 'mean'), 1)}"
          f" | atk cpu {rg([x['cpu_throttle']['attacker1']['cpus_used'] for x in v])}"
          f" | tel_call_max {rg([x['telemetry_call_s']['max'] for x in v])} nft_read_max {rg([x['nft_read_s']['max'] for x in v], 3)}"
          f" | dt_max {rg([x['step_dt_s']['max'] for x in v], 3)}")
b = runs["benign"]
for h in ("benign1", "benign2"):
    print(f"benign {h}: pkt mean {rg([x['hosts'][h]['pkt_rate']['mean'] for x in b], 1)} max {rg([x['hosts'][h]['pkt_rate']['max'] for x in b], 1)}"
          f" conn mean {rg([x['hosts'][h]['new_conn_rate']['mean'] for x in b], 2)}")
print("reset moi luot do (gom stop_traffic):", rg([x["reset_s"]["total"] for g in runs.values() for x in g]))
print("benign-only 30s: request xong", [x["benign_done"] for x in b], "thanh cong trong 4s", [x["benign_good"] for x in b])

# ---- gate (SPEC §11, #35): so p95 benign cua tung host, tung luot voi latency_gate_threshold ----
import yaml
gate_ms = yaml.safe_load(open(os.path.join(ROOT, "config", "experiment.yaml"), encoding="utf-8"))["chosen"]["latency_gate_threshold"]
print(f"\n== gate: p95 benign >= {gate_ms}ms, moi mau = 1 host cua 1 luot (6 mau moi muc) ==")
for g in ("benign", "port_scan", "syn_500", "syn_2000", "syn_max", "http_flood_c100", "http_flood_c200", "http_flood_c400"):
    p95 = [h["p95_ms"] for x in runs[g] for h in x["benign_window"].values() if h]
    print(f"{g:16s} {sum(p >= gate_ms for p in p95)}/{len(p95)} | availability thap nhat {min(x['probes']['availability'] for x in runs[g])}"
          f" | web con song sau {sum(x['web_up_after'] for x in runs[g])}/{len(runs[g])} luot")
