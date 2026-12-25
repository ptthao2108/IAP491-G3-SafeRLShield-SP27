"""Tong hop muc B tu cac summary.json ma index.txt tro toi. Ti le benign bi mat tinh theo benign-only CUNG VONG."""
import json, os, re, statistics as st

OUT = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(OUT)))
rows, check = [], None
for line in open(os.path.join(OUT, "index.txt"), encoding="utf-8"):
    m = re.match(r"\S+ (\S+) ma_thoat=(\d+) (\S+)", line)
    if not m:
        continue
    label, _, folder = m.groups()
    s = json.load(open(os.path.join(ROOT, folder.replace("\\", "/"), "summary.json"), encoding="utf-8"))
    if label == "check_reset":
        check = s
        continue
    rnd = int(label[4])
    for key, v in s.items():
        if isinstance(v, dict) and "valid" in v:
            name = {"vong%d_syn2000" % rnd: "syn_2000", "vong%d_synmax" % rnd: "syn_max"}.get(label)
            name = name or {"syn_flood": "syn_500"}.get(key, key)
            rows.append((rnd, name, v))

base = {r: v["benign_done"] for r, n, v in rows if n == "benign"}
ORDER = ["idle", "benign", "http_flood_c100", "http_flood_c200", "http_flood_c400", "port_scan", "syn_500", "syn_2000", "syn_max"]
print("luot:", len(rows), "| khong hop le:", [(r, n, v["invalid_reasons"]) for r, n, v in rows if not v["valid"]])
print("benign-only, request xong moi vong:", base)

def rng(xs, d=0):
    xs = [x for x in xs if x is not None]
    return "-" if not xs else f"{min(xs):.{d}f}..{max(xs):.{d}f}"

print(f"{'phase':16s} {'n':>2} {'avail':>11} {'benign_p95_ms':>13} {'mat_%':>8} {'probe_p95':>10} {'conn/s':>13} {'atk_cpu':>9} {'tel_max_s':>9} {'web_miss':>8} {'conns':>6}")
for name in ORDER:
    v = [(r, x) for r, n, x in rows if n == name]
    p95 = [h["p95_ms"] for _, x in v for h in x["benign_window"].values() if h]
    lost = [100 * (1 - x["benign_good"] / base[r]) for r, x in v if x["benign_good"] is not None and name not in ("idle", "benign")]
    atk = [x["hosts"]["attacker1"]["new_conn_rate"]["mean"] for _, x in v]
    cpu = [x["cpu_throttle"]["attacker1"]["cpus_used"] for _, x in v]
    print(f"{name:16s} {len(v):2d} {rng([x['probes']['availability'] for _, x in v], 3):>11} {rng(p95):>13} {rng(lost):>8} "
          f"{rng([x['probes']['latency_p95_ms'] for _, x in v]):>10} {rng(atk):>13} {rng(cpu, 2):>9} "
          f"{rng([x['telemetry_call_s']['max'] for _, x in v], 2):>9} {sum(x['web_metrics_missing'] for _, x in v):>8} "
          f"{rng([x['web_conns_from_attacker']['max'] for _, x in v]):>6}")

print("\nbenign moi ket noi/s:", rng([v["hosts"][h]["new_conn_rate"]["mean"] for _, n, v in rows if n == "benign" for h in ("benign1", "benign2")], 2),
      "| goi/s:", rng([v["hosts"][h]["pkt_rate"]["mean"] for _, n, v in rows if n == "benign" for h in ("benign1", "benign2")], 1),
      "| goi/s max:", rng([v["hosts"][h]["pkt_rate"]["max"] for _, n, v in rows if n == "benign" for h in ("benign1", "benign2")], 1))
for name in ("port_scan", "syn_500", "syn_2000", "syn_max", "http_flood_c200"):
    v = [x for _, n, x in rows if n == name]
    print(name, "| attacker goi/s:", rng([x["hosts"]["attacker1"]["pkt_rate"]["mean"] for x in v]),
          "| SYN != cong 80:", [x.get("scan_syn_to_non80_packets") for x in v] if name == "port_scan" else "-",
          "| web song sau:", all(x["web_up_after"] for x in v),
          "| nft_read max:", rng([x["nft_read_s"]["max"] for x in v], 2), "| step dt max:", rng([x["step_dt_s"]["max"] for x in v], 2))
print("reset (luot do):", rng([v["reset_s"]["total"] for _, _, v in rows], 2), "| reset x5:", check["reset"]["total_s"])
print("nft check:", check["check"]["nft_check_rate_limit"]["ok"], check["check"]["nft_check_set_24"]["ok"], "| web LISTEN:", check["check"]["web_listen"]["output"])
