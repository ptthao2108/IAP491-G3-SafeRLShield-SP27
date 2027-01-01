"""Tổng hợp một đợt chạy lab theo tiêu chí viết trước (T1-T6). CHỈ ĐỌC: không ghi file, không gọi docker hay nft.

Dùng cho `results/overnight_20261229/` (tiêu chí ở `tieu_chi.txt` cùng thư mục). Đọc `summary_<tag>.json` và
`episode_<tag>.csv`; in số, không kết luận đạt hay không (ngưỡng nằm ở tiêu chí, không ở script).

Cách dùng:  python scripts/summarize_overnight.py [--dir results/overnight_20261229]

Nhóm tag (theo tiêu chí): a3s_r*, a3e_r* (benign_only, đầu và cuối đợt), n20000_r* và s20000_r* (http_flood seed chẵn,
No-op và Static), n20001_r* (seed lẻ, No-op). Bước tấn công là các hàng có attack_active = 1.
Percentile: nội suy tuyến tính (cùng quy ước numpy mặc định); median: statistics.median.
"""
import argparse
import csv
import glob
import json
import os
import statistics
import sys

GROUPS = {
    "a3s": "a3s_r",
    "a3e": "a3e_r",
    "noop_even": "n20000_r",
    "static_even": "s20000_r",
    "noop_odd": "n20001_r",
}


def percentile(values, q):
    v = sorted(values)
    if not v:
        return None
    k = (len(v) - 1) * q / 100.0
    lo = int(k)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def load(dirpath, prefix):
    runs = []
    for path in sorted(glob.glob(os.path.join(dirpath, f"summary_{prefix}*.json"))):
        tag = os.path.basename(path)[len("summary_"):-len(".json")]
        with open(path, encoding="utf-8") as f:
            summary = json.load(f)
        with open(os.path.join(dirpath, f"episode_{tag}.csv"), encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        runs.append({"tag": tag, "s": summary, "rows": rows})
    return runs


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def attack_probe_p95(run):
    vals = [fnum(r["health_latency_ms"]) for r in run["rows"] if r["attack_active"] == "1"]
    vals = [v for v in vals if v is not None]
    return percentile(vals, 95), len(vals)


def benign_hosts(run):
    """Host benign đã chạy Locust; summary trước 2026-12-31 không có locust_by_host và chỉ chạy benign1."""
    return tuple(sorted(run["s"].get("locust_by_host") or ("benign1",)))


def benign_requests(run):
    return sum(run["s"]["web_requests_by_host"][h] for h in benign_hosts(run))


def fmt(x, nd=1):
    return "n/a" if x is None else f"{x:.{nd}f}"


def main():
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="results/overnight_20261229")
    a = ap.parse_args()
    g = {k: load(a.dir, p) for k, p in GROUPS.items()}
    allruns = [r for runs in g.values() for r in runs]
    if not allruns:
        print(f"không thấy summary_*.json trong {a.dir}")
        return 1

    print(f"Thư mục: {a.dir}; {len(allruns)} episode")
    for k, runs in g.items():
        print(f"  {k}: {[r['tag'] for r in runs]}")

    print("\nT1 p95 Locust benign-only (ms, cả episode):")
    p95 = {k: [r["s"]["locust"]["p95_latency_ms"] for r in g[k]] for k in ("a3s", "a3e")}
    both = p95["a3s"] + p95["a3e"]
    print(f"  đầu đợt {p95['a3s']}  cuối đợt {p95['a3e']}  lớn nhất {max(both) if both else 'n/a'}")
    ok200 = [sum(1 for x in r["rows"] if x["health_ok"] == "1") for r in allruns]
    print(f"  health_ok = 1: {ok200} / {[len(r['rows']) for r in allruns]} bước")

    print("\nT2 p95 Locust No-op seed chẵn (ms, cả episode):")
    n = [r["s"]["locust"]["p95_latency_ms"] for r in g["noop_even"]]
    print(f"  {n}  trung vị {statistics.median(n) if n else 'n/a'}")
    print("  p95 health probe riêng các bước tấn công (ms):")
    for k in ("noop_even", "static_even", "noop_odd"):
        print(f"    {k}: " + ", ".join(f"{r['tag']}={fmt(attack_probe_p95(r)[0])} (n={attack_probe_p95(r)[1]})" for r in g[k]))
    print("    benign-only cả episode: " + ", ".join(
        f"{r['tag']}={fmt(percentile([fnum(x['health_latency_ms']) for x in r['rows'] if fnum(x['health_latency_ms']) is not None], 95))}"
        for k in ('a3s', 'a3e') for r in g[k]))

    print("\nT3 trôi theo thời gian:")
    if p95["a3s"] and p95["a3e"]:
        print(f"  trung vị đầu {statistics.median(p95['a3s'])}, cuối {statistics.median(p95['a3e'])}, "
              f"hiệu cuối trừ đầu {statistics.median(p95['a3e']) - statistics.median(p95['a3s'])}")

    print("\nT4 attacker theo seed:")
    for k in ("noop_even", "noop_odd"):
        for r in g[k]:
            s = r["s"]
            w = s["web_requests_by_host"]
            print(f"  {r['tag']}: seed {s['scenario_seed']} attackers {s['attackers']} "
                  f"exit {s['attack_exit_codes_by_attacker']} request attacker1={w['attacker1']} attacker2={w['attacker2']}")

    print("\nT5 mitigation Static so với No-op cùng seed (chỉ báo, không chọn ngưỡng):")
    noop_req = [r["s"]["web_requests_attackers"] for r in g["noop_even"]]
    if noop_req:
        mean_noop = statistics.mean(noop_req)
        print(f"  request attacker No-op {noop_req} trung bình {mean_noop:.1f}")
        mit = [1 - r["s"]["web_requests_attackers"] / mean_noop for r in g["static_even"]]
        print(f"  Static {[r['s']['web_requests_attackers'] for r in g['static_even']]}  giảm so với trung bình No-op "
              f"{[round(m * 100, 1) for m in mit]} %")
        for r, nr in zip(g["static_even"], noop_req):
            print(f"    {r['tag']}: giảm {100 * (1 - r['s']['web_requests_attackers'] / nr):.1f} % so với No-op cùng lượt")
    hosts = sorted({benign_hosts(r) for r in allruns})
    req = {k: [benign_requests(r) for r in g[k]] for k in g}
    base = req["a3s"] + req["a3e"]
    if len(hosts) > 1:
        print(f"  các lượt chạy khác host benign {hosts}: không so được request benign")
    elif base:
        mb = statistics.mean(base)
        print(f"  request benign ({'+'.join(hosts[0])}) benign-only: trung bình {mb:.1f} (nhỏ nhất {min(base)}, lớn nhất {max(base)})")
        for k in ("noop_even", "static_even"):
            if req[k]:
                print(f"    {k}: trung bình {statistics.mean(req[k]):.1f}, mất {100 * (1 - statistics.mean(req[k]) / mb):.2f} % so với benign-only")

    print("\nT6 hợp lệ, thời gian, checker:")
    print(f"  valid {sum(1 for r in allruns if r['s']['valid'])}/{len(allruns)}, "
          f"final_rollback_ok {sum(1 for r in allruns if r['s']['final_rollback_ok'])}/{len(allruns)}, "
          f"đủ 200 bước {sum(1 for r in allruns if r['s']['steps'] == 200)}/{len(allruns)}")
    print(f"  reset_s.total: {min(r['s']['reset_s']['total'] for r in allruns)}-{max(r['s']['reset_s']['total'] for r in allruns)} s; "
          f"max_step_elapsed_s lớn nhất {max(r['s']['max_step_elapsed_s'] for r in allruns)} s")
    for k in ("noop_even", "noop_odd", "static_even"):
        print(f"  max_step_elapsed_s {k}: {[r['s']['max_step_elapsed_s'] for r in g[k]]}")
    for r in g["static_even"]:
        c = r["s"]["checker"]["rule_age"]
        print(f"  checker {r['tag']}: {c['status']}, {c['n_violations']} vi phạm, rule liên tục lâu nhất {c['max_continuous_s']:.2f} s "
              f"(tối đa {c['max_seconds']} s, dung sai {c['tolerance_s']} s), snapshot {r['s']['checker']['snapshots']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
