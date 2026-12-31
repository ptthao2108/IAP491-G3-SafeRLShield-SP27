"""Chấm C1, C2 của tieu_chi.txt từ các lượt trong index.json. Chạy trong thư mục này."""
import csv, json, math, statistics as st

index = json.load(open("index.json", encoding="utf-8"))
conn = lambda x: math.expm1(x * math.log1p(5000))  # ngược log1p/log1p(CONN_MAX)
lines = []
for level in ("500", "1000", "2000", "1000000"):
    runs = sorted((e for e in index if e["level"] == level and e["valid"]), key=lambda e: e["rep"])
    c1, loads, rates, dts, collect, ct, p95, fails, health, over = [], [], [], [], [], [], [], [], [], []
    for e in runs:
        rows = list(csv.DictReader(open(e["csv"], encoding="utf-8")))
        attack = [r for r in rows if r["attack_active"] in ("1", "True")][1:]  # bỏ bước tấn công đầu
        load = [max(float(r["obs_S2_pkt_rate"]), float(r["obs_S2_new_conn_rate"])) for r in attack]
        c1.append(f"{sum(x >= 0.8 for x in load)}/{len(load)}")
        loads += load
        rates += [conn(float(r["obs_S2_new_conn_rate"])) for r in attack]
        step = [float(r["step_elapsed_s"]) for r in rows]
        over.append(sum(x > 5.5 for x in step))
        dts += step
        collect += [float(r["collect_ms"]) for r in rows]
        ct += [int(float(r["conntrack_total"])) for r in rows]
        health += [int(r["health_ok"]) for r in rows]
        summary = json.load(open(e["summary"], encoding="utf-8"))
        p95.append(summary["locust"].get("p95_latency_ms"))
        fails.append(summary["locust"].get("failures"))
    lines += [f"SYN {level}  luot={len(runs)}",
              f"  C1 buoc co tai >= 0.8 moi luot: {c1}; tai min/trung vi/max = {min(loads):.3f}/{st.median(loads):.3f}/{max(loads):.3f}",
              f"  ket noi/s min/trung vi/max = {min(rates):.0f}/{st.median(rates):.0f}/{max(rates):.0f}",
              f"  C2 buoc > 5,5s moi luot: {over}; dai nhat {max(dts):.2f}s / {len(dts)} buoc",
              f"  collect_ms max {max(collect):.0f}; conntrack max {max(ct)}",
              f"  benign p95_ms {p95}; failures {fails}; health_ok {sum(health)}/{len(health)}"]
open("tong_hop.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
print("\n".join(lines))
