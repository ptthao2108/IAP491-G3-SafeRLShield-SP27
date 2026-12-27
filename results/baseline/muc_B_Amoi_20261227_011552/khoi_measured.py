"""Sinh khối `measured` (kèm `attack`) và `gate` của config/experiment.yaml từ dữ liệu thô của một lần chạy mục B.
Dùng:  python -X utf8 khoi_measured.py <thư mục mục B> --check   # so với config hiện tại (kiểm phép tính trên dữ liệu đã có)
       python -X utf8 khoi_measured.py <thư mục mục B> --json    # in dict
Cần trong thư mục: index.txt, tong_hop.txt, phan_C.txt (chạy tong_hop.py và phan_C.py trước). Không gọi Docker."""
import glob, json, os, re, sys

OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else os.path.dirname(os.path.abspath(__file__))
ROOT = OUT
while not os.path.exists(os.path.join(ROOT, "config", "experiment.yaml")):
    ROOT = os.path.dirname(ROOT)
SYN_RATE_KEY = {"syn_500": "500", "syn_2000": "2000", "syn_max": "1000000"}


def load_runs():
    """group -> list (3 vòng) của {summary, samples}."""
    runs = {}
    for line in open(os.path.join(OUT, "index.txt"), encoding="utf-8"):
        m = re.match(r"\S+ (\S+) ma_thoat=0 (\S+)", line)
        if not m or m[1] == "check_reset":
            continue
        label, folder = m[1], os.path.join(ROOT, m[2].replace("\\", "/"))
        summ = json.load(open(os.path.join(folder, "summary.json"), encoding="utf-8"))
        if label.endswith("_syn2000"):
            pairs = [("syn_2000", "syn_flood")]
        elif label.endswith("_synmax"):
            pairs = [("syn_max", "syn_flood")]
        else:
            pairs = [(g, g) for g in ("idle", "benign", "http_flood_c100", "http_flood_c200", "http_flood_c400", "port_scan")]
            pairs.append(("syn_500", "syn_flood"))
        for group, key in pairs:
            samples = json.load(open(os.path.join(folder, key + ".json"), encoding="utf-8"))["samples"] if os.path.exists(os.path.join(folder, key + ".json")) else []
            runs.setdefault(group, []).append({"s": summ[key], "samples": samples})
    return runs


def rng(xs, d):
    lo, hi = round(min(xs), d), round(max(xs), d)
    return lo if lo == hi else [lo, hi]


def conn_rate(host):
    return next(v for k, v in host.items() if k.startswith("new_conn"))


def compute():
    R = load_runs()
    g = lambda grp, f: [f(r["s"]) for r in R[grp]]
    tele = lambda grp: rng(g(grp, lambda s: s["telemetry_call_s"]["max"]), 2)
    tong = open(os.path.join(OUT, "tong_hop.txt"), encoding="utf-8").read()
    phanc = open(os.path.join(OUT, "phan_C.txt"), encoding="utf-8").read()
    rx5 = re.search(r"reset x5: \{.*?'mean': ([\d.]+).*?'max': ([\d.]+)\}", tong)
    rl = re.search(r"reset \(luot do\): (-?[\d.]+)\.\.(-?[\d.]+)", tong)
    conn_max_benign = float(re.search(r"conn max ([\d.]+)", phanc.split("benign moi buoc")[1])[1])
    scan_conn_max = float(re.search(r"port_scan\s+ip_21\s+\d+\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+([\d.]+)", phanc)[1])
    allg = [r["s"] for grp in R for r in R[grp]]
    benign_hosts = lambda h, k: rng([r["s"]["hosts"][h]["pkt_rate"][k] for r in R["benign"]], 1)
    out = {"measured": {
        "step_overhead_s": {
            "nft_read_max": round(max(s["nft_read_s"]["max"] for s in allg if "nft_read_s" in s), 3),
            "step_dt_max": round(max(s["step_dt_s"]["max"] for s in allg if "step_dt_s" in s), 3),
            "telemetry_call_max": {"idle": tele("idle"), "benign": tele("benign"), "http_flood_200": tele("http_flood_c200"),
                                   "syn_max": tele("syn_max")}},
        "reset_total_s": {"mean": float(rx5[1]), "max": float(rx5[2]), "trong_luot_do": [float(rl[1]), float(rl[2])]},
        "benign": {
            "benign1_pkt_rate": {"mean": benign_hosts("benign1", "mean"), "max": benign_hosts("benign1", "max")},
            "benign2_pkt_rate": {"mean": benign_hosts("benign2", "mean"), "max": benign_hosts("benign2", "max")},
            "new_conn_rate": {"mean": rng([conn_rate(r["s"]["hosts"][h])["mean"] for r in R["benign"] for h in ("benign1", "benign2")], 2),
                              "max_step": conn_max_benign},
            "availability": rng(g("benign", lambda s: s["probes"]["availability"]), 2),
            "latency_p95_ms": rng(g("benign", lambda s: s["probes"]["latency_p95_ms"]), 2),
            "request_30s": rng(g("benign", lambda s: s["benign_good"]), 0)},
        "idle": {"availability": rng(g("idle", lambda s: s["probes"]["availability"]), 2),
                 "latency_p95_ms": rng(g("idle", lambda s: s["probes"]["latency_p95_ms"]), 2)},
    }}
    p95s = lambda grp: [r["s"]["benign_window"][h]["p95_ms"] for r in R[grp] for h in ("benign1", "benign2")]
    # SPEC §12: 1 - benign thành công / benign-only cùng vòng (các lượt syn_2000, syn_max không có sẵn benign_lost_share)
    lost = lambda grp: [float(f"{(1 - r['s']['benign_good'] / R['benign'][i]['s']['benign_good']) * 100:.0f}") for i, r in enumerate(R[grp])]
    conntrack = lambda grp: max(x["conntrack_total"] for r in R[grp] for x in r["samples"] if x.get("conntrack_total") is not None)
    cell = lambda grp, extra=None: {
        **({"conn_s": rng(g(grp, lambda s: conn_rate(s["hosts"]["attacker1"])["mean"]), 1)} if grp != "port_scan" else {}),
        **(extra or {}),
        "benign_lost_pct": rng(lost(grp), 0), "benign_p95_ms": rng(p95s(grp), 1),
        "availability": rng(g(grp, lambda s: s["probes"]["availability"]), 2),
        "attacker_cpus_used": rng(g(grp, lambda s: s["cpu_throttle"]["attacker1"]["cpus_used"]), 2),
        "telemetry_call_s_max": tele(grp), "conntrack_max": conntrack(grp)}
    atk = {"benign_only": {"request_30s": rng(g("benign", lambda s: s["benign_good"]), 0), "benign_p95_ms": rng(p95s("benign"), 1),
                           "availability": rng(g("benign", lambda s: s["probes"]["availability"]), 2)},
           "syn_flood": {SYN_RATE_KEY[k]: cell(k) for k in ("syn_500", "syn_2000", "syn_max")},
           "http_flood": {str(c): cell(f"http_flood_c{c}", {"pkt_s": rng(g(f"http_flood_c{c}", lambda s: s["hosts"]["attacker1"]["pkt_rate"]["mean"]), 1)})
                          for c in (100, 200, 400)}}
    ps = cell("port_scan")
    ps.pop("attacker_cpus_used")
    scan = rng(g("port_scan", lambda s: s["scan_syn_to_non80_packets"]), 0)
    atk["port_scan"] = {"conn_s_mean": rng(g("port_scan", lambda s: conn_rate(s["hosts"]["attacker1"])["mean"]), 1),
                        "conn_s_max_step": scan_conn_max, "syn_to_non80_packets": scan, **ps}
    out["measured"]["attack"] = atk
    gate_line = {m[1]: (int(m[2]), m[3]) for m in re.finditer(r"^(\S+)\s+(\d)/6 \| availability thap nhat ([\d.]+) \| web con song sau 3/3 luot", phanc.split("== gate")[1], re.M)}
    txt = lambda k: {6: "6/6 (qua)", 0: "0/6 (không qua)"}.get(k, f"{k}/6 mẫu p95 >= 400ms (không rõ ràng)")
    out["gate"] = {"http_flood": {str(c): txt(gate_line[f"http_flood_c{c}"][0]) for c in (100, 200, 400)},
                   "syn_flood": {SYN_RATE_KEY[k]: txt(gate_line[k][0]) for k in ("syn_500", "syn_2000", "syn_max")}}
    out["_port_scan_gate_p95"] = f"{gate_line['port_scan'][0]}/6"
    out["_web_alive_all"] = all(len(R[grp]) == 3 for grp in R) and "web con song sau 3/3 luot" in phanc
    return out


def close(a, b, tol=0.051):
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(close(a[k], b[k]) for k in a)
    if isinstance(a, list) != isinstance(b, list):
        a, b = (a if isinstance(a, list) else [a, a]), (b if isinstance(b, list) else [b, b])
    if isinstance(a, list):
        return len(a) == len(b) and all(close(x, y) for x, y in zip(a, b))
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(a - b) <= max(tol, 1e-9)
    return a == b


def walk(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                print(f"  KHÁC KHÓA {path}/{k}: tính {a.get(k, '<thiếu>')} | config {b.get(k, '<thiếu>')}")
            else:
                walk(a[k], b[k], f"{path}/{k}")
    elif not close(a, b):
        print(f"  LỆCH {path}: tính {a} | config {b}")


if __name__ == "__main__":
    new = compute()
    if "--check" in sys.argv:
        import yaml
        cfg = yaml.safe_load(open(os.path.join(ROOT, "config", "experiment.yaml"), encoding="utf-8"))
        cur = {"measured": cfg["measured"], "gate": {k: cfg["gate"][k] for k in ("http_flood", "syn_flood")}}
        print("so với config hiện tại:")
        walk({"measured": new["measured"], "gate": new["gate"]}, cur)
        print("xong so sánh")
    else:
        print(json.dumps(new, ensure_ascii=False, indent=1))
