"""So sánh Kali VM với Docker Desktop theo tieu_chi_so_sanh_vm.txt (sha256 633da470da551311, chốt trước khi có số Kali).
Chạy từ gốc repo: python so_sanh_vm.py > so_sanh_vm.txt. Chỉ đọc file trong results/baseline; không gọi Docker."""
import io, json, os, re, statistics as st, sys
from collections import defaultdict

ROOT = "d:/IAP491_SafeRL/IAP491-G3-SafeRLShield-SP27"
sys.path.insert(0, ROOT)
os.chdir(ROOT)
from scripts import threshold_analysis as ta  # noqa: E402
from scripts import threshold_report as tr  # noqa: E402

B = ROOT + "/results/baseline/"
W = {"sweep": B + "20261225_132932_threshold_sweep", "probe": B + "20261225_194049_rate_probe", "ttl": B + "20261225_211959_ttl_test"}
K = {"sweep": B + "20261226_021849_threshold_sweep", "probe": B + "20261226_061218_rate_probe", "ttl": B + "20261226_070208_ttl_test"}

_orig = ta.load_index


def _local_index(d):
    """index.json ghi đường dẫn tuyệt đối của máy chạy: đọc file cùng tên trong chính thư mục."""
    items = _orig(d)
    for e in items:
        for k in ("summary", "csv"):
            if e.get(k):
                e[k] = os.path.join(d, re.split(r"[\\/]", e[k])[-1])
    return items


ta.load_index = _local_index


def raw_index(d):
    with open(os.path.join(d, "index.json"), encoding="utf-8") as f:
        idx = json.load(f)
    return idx if isinstance(idx, list) else idx.get("episodes", [])


def cells(d, base_dir):
    eps = tr.load(d)
    base_eps = tr.load(base_dir)
    base = [e["sum"]["locust"]["rps"] for e in base_eps if e["group"] == "A" and e["scenario"] == "benign_only"]
    brps = ta.median(base)
    by = defaultdict(list)
    for e in eps:
        s, rows = e["sum"], e["rows"]
        m = {"p95_ms": s["locust"]["p95_latency_ms"], "availability": ta.availability(rows),
             "benign_lost": ta.benign_lost(s["locust"]["rps"], brps),
             "reduction": ta.reduction(rows, e["attackers"]) if e["scenario"] != "benign_only" else None}
        by[(e["group"], e["policy"], e["rate_limit_pps"], tr.cell_key(e), e.get("ttl"))].append(m)
    return by, brps


def inrange(wv, kv):
    wv, kv = [x for x in wv if x is not None], [x for x in kv if x is not None]
    if not wv or not kv:
        return None
    return min(wv) <= st.median(kv) <= max(wv)


def compare(name, wd, kd, wbase, kbase):
    wc, wb = cells(wd, wbase)
    kc, kb = cells(kd, kbase)
    print(f"\n######## {name}: benign rps nền Windows={wb:.2f}  Kali={kb:.2f}")
    common = [k for k in kc if k in wc]
    print(f"ô chung: {len(common)} | chỉ có ở Kali: {[k for k in kc if k not in wc]} | chỉ có ở Windows: {[k for k in wc if k not in kc]}")
    for metric in ("p95_ms", "availability", "benign_lost", "reduction"):
        res, out = [], []
        for k in common:
            r = inrange([m[metric] for m in wc[k]], [m[metric] for m in kc[k]])
            if r is None:
                continue
            res.append(r)
            if not r:
                wv, kv = [m[metric] for m in wc[k] if m[metric] is not None], [m[metric] for m in kc[k] if m[metric] is not None]
                out.append((k, (min(wv), max(wv)), st.median(kv), len(kc[k])))
        print(f"\n[{metric}] trong dải Windows: {sum(res)}/{len(res)} ô, lệch: {len(res) - sum(res)}")
        for k, (lo, hi), med, n in out:
            print(f"    LỆCH {k[0]} {k[1]} rl={k[2]} ttl={k[4]} {k[3]}: Windows {lo:.3f}..{hi:.3f} | Kali trung vị {med:.3f} (n={n})")
    # nhiễu: độ rộng 3 lượt
    for metric in ("p95_ms", "benign_lost"):
        ws = [max(v) - min(v) for k in common if len(v := [m[metric] for m in wc[k] if m[metric] is not None]) > 1]
        ks = [max(v) - min(v) for k in common if len(v := [m[metric] for m in kc[k] if m[metric] is not None]) > 1]
        if ws and ks:
            print(f"nhiễu {metric}: độ rộng trung vị 3 lượt Windows {st.median(ws):.3f} | Kali {st.median(ks):.3f} (n ô {len(ws)}/{len(ks)})")
    return wc, kc


def gate(by):
    out = {}
    for k, ms in by.items():
        if k[0] == "A":
            cell = k[3]
            out[cell] = False if cell.startswith("benign_only") else ta.passes_gate(ta.median([m["p95_ms"] for m in ms]), ta.median([m["availability"] for m in ms]))
    return out


def section(text, head):
    lines, on, out = text.splitlines(), False, []
    for ln in lines:
        if ln.startswith("== "):
            on = ln.startswith("== " + head)
        if on:
            out.append(ln)
    return "\n".join(out)


print("== TIÊU CHÍ: kali_vm_20261226_meta/tieu_chi_so_sanh_vm.txt (sha256 633da470da551311)")

# --- 1, 2, 3, 4: sweep, probe, ttl
wc_s, kc_s = compare("SWEEP (A,B,C)", W["sweep"], K["sweep"], W["sweep"], K["sweep"])
gw, gk = gate(wc_s), gate(kc_s)
print("\n[2] Gate K5 (nhóm A, no_defense): ô đổi QUA/không qua so với Windows:", [(c, gw[c], gk[c]) for c in gw if c in gk and gw[c] != gk[c]] or "không ô nào đổi", "| tổng ô A:", len(gw))
compare("PROBE (D)", W["probe"], K["probe"], W["sweep"], K["sweep"])
compare("TTL-TEST", W["ttl"], K["ttl"], W["sweep"], K["sweep"])

print("\n[3] Mức rate-limit chọn (K4) và mitigation theo request (đợt D)")
for tag, d, bd in (("Windows probe", W["probe"], W["sweep"]), ("Kali probe", K["probe"], K["sweep"]),
                   ("Windows sweep(C)", W["sweep"], ""), ("Kali sweep(C)", K["sweep"], "")):
    print(f"--- {tag}\n" + section(tr.report(d, bd), "K4"))
print("\n[4] TTL-test (K4 không áp dụng; mitigation theo TTL)")
for tag, d, bd in (("Windows ttl", W["ttl"], W["sweep"]), ("Kali ttl", K["ttl"], K["sweep"])):
    t = tr.report(d, bd)
    print(f"--- {tag}\n" + "\n".join(ln for ln in t.splitlines() if "ttl=" in ln and "mitigation" not in ln.lower() or ln.startswith("rate=")))

# --- 6, 7: thời gian và hợp lệ
print("\n[6] Thời gian: tổng wall_s các episode, trung bình, hợp lệ trong index")
for stage in ("sweep", "probe", "ttl"):
    for tag, D in (("Windows", W), ("Kali   ", K)):
        it = raw_index(D[stage])
        tot = sum(e["wall_s"] for e in it)
        print(f"  {stage:5s} {tag}: {len(it):3d} episode, tổng {tot:8.0f} s = {tot / 3600:5.2f} h, trung bình {tot / len(it):6.1f} s, hợp lệ {sum(1 for e in it if e['valid'])}/{len(it)}")
    print()
print("[7] Episode không hợp lệ trong index cuối:")
for stage in ("sweep", "probe", "ttl"):
    for tag, D in (("Windows", W), ("Kali", K)):
        bad = [(e["tag"], e["returncode"], e["power_before"], e["power_after"]) for e in raw_index(D[stage]) if not e["valid"]]
        print(f"  {stage} {tag}: {bad or 'không có'}")

# --- 5: mục B bằng chính tong_hop.py của Windows, thêm trung vị
src = open(B + "muc_B_20261225_000808/tong_hop.py", encoding="utf-8").read()
src = src.replace('''def rng(xs, d=0):
    xs = [x for x in xs if x is not None]
    return "-" if not xs else f"{min(xs):.{d}f}..{max(xs):.{d}f}"''', '''def rng(xs, d=0):
    xs = [x for x in xs if x is not None]
    return "-" if not xs else f"{min(xs):.{d}f}..{max(xs):.{d}f}~{sorted(xs)[len(xs)//2] if len(xs)%2 else (sorted(xs)[len(xs)//2-1]+sorted(xs)[len(xs)//2])/2:.{d}f}"''')
assert "~{sorted" in src, "không thay được rng"


def run_B(outdir):
    buf, old = io.StringIO(), sys.stdout
    sys.stdout = buf
    try:
        exec(compile(src, "tong_hop.py", "exec"), {"__file__": os.path.join(outdir, "tong_hop.py"), "__name__": "__main__"})
    finally:
        sys.stdout = old
    return buf.getvalue()


tw, tk = run_B(B + "muc_B_20261225_000808"), run_B(B + "muc_B_vm_20261226_072329")
print("\n######## [5] MỤC B (tong_hop.py của Windows chạy trên cả hai; dạng min..max~trung vị)")
print("--- Windows\n" + tw + "\n--- Kali\n" + tk)
cols = ["avail", "benign_p95_ms", "mat_%", "probe_p95", "conn/s", "atk_cpu", "tel_max_s"]
PHASES = ("idle", "benign", "http_flood_c100", "http_flood_c200", "http_flood_c400", "port_scan", "syn_500", "syn_2000", "syn_max")
pw = {l.split()[0]: l.split() for l in tw.splitlines() if len(l.split()) > 5 and l.split()[0] in PHASES and l.split()[1].isdigit()}
pk = {l.split()[0]: l.split() for l in tk.splitlines() if len(l.split()) > 5 and l.split()[0] in PHASES and l.split()[1].isdigit()}


def parse(tok):
    m = re.match(r"(-?[\d.]+)\.\.(-?[\d.]+)~(-?[\d.]+)", tok)
    return (float(m[1]), float(m[2]), float(m[3])) if m else None


print("\n[5] Trung vị Kali nằm trong [min,max] Windows, theo pha và chỉ số (rule 1):")
tot_in = tot = 0
for ph in pw:
    for ci, cname in enumerate(cols, start=2):
        w, k = parse(pw[ph][ci]) if len(pw[ph]) > ci else None, parse(pk[ph][ci]) if len(pk.get(ph, [])) > ci else None
        if not w or not k:
            continue
        ok = w[0] <= k[2] <= w[1]
        tot += 1
        tot_in += ok
        if not ok:
            print(f"    LỆCH {ph:16s} {cname:14s} Windows {w[0]}..{w[1]} | Kali trung vị {k[2]} (Kali {k[0]}..{k[1]})")
print(f"    tổng: trong dải {tot_in}/{tot}")
