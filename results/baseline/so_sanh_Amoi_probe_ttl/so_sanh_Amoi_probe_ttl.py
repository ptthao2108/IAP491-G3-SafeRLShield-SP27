"""So sánh probe (đợt D) và ttl-test của A mới với A cũ (Windows, bỏ internal) và B (Kali), theo tieu_chi_so_sanh_vm.txt (quy tắc 1, 3, 4, 6, 7, 8):
"trong dải" nếu trung vị 3 lượt của A mới nằm trong [min,max] của 3 lượt bên kia. Chạy từ gốc repo: python -X utf8 <file> > so_sanh.txt.
Nền benign_lost của A mới: thư mục A mới không có sweep nên không có benign_only no_defense nhóm A; dùng 3 episode benign_only của chính đợt D
(policy rate_limit_probe, K1 cho thấy không có bước nào đề xuất action), gán nhãn nhóm A trong bộ nhớ (hậu tố ::base), không sửa file. Chỉ đọc results/baseline."""
import json, os, re, statistics as st, sys
from collections import defaultdict
ROOT = "d:/IAP491_SafeRL/IAP491-G3-SafeRLShield-SP27"
sys.path.insert(0, ROOT); os.chdir(ROOT)
from scripts import threshold_analysis as ta, threshold_report as tr  # noqa: E402

B = ROOT + "/results/baseline/"
OLD = {"sweep": B + "20261225_132932_threshold_sweep", "probe": B + "20261225_194049_rate_probe", "ttl": B + "20261225_211959_ttl_test"}
KAL = {"sweep": B + "20261226_021849_threshold_sweep", "probe": B + "20261226_061218_rate_probe", "ttl": B + "20261226_070208_ttl_test"}
NEW = {"probe": B + "20261227_020737_rate_probe", "ttl": B + "20261227_025519_ttl_test"}
NEW_BASE = NEW["probe"] + "::base"

_orig_load, _orig_idx = tr.load, ta.load_index


def _local_index(d):
    items = _orig_idx(d)
    for e in items:
        for k in ("summary", "csv"):
            if e.get(k):
                e[k] = os.path.join(d, re.split(r"[\\/]", e[k])[-1])
    return items


def _load(d):
    if d.endswith("::base"):
        eps = _orig_load(d[:-6])
        for e in eps:
            if e["scenario"] == "benign_only":
                e["group"] = "A"
        return eps
    return _orig_load(d)


ta.load_index, tr.load = _local_index, _load


def raw_index(d):
    idx = json.load(open(os.path.join(d.replace("::base", ""), "index.json"), encoding="utf-8"))
    return idx if isinstance(idx, list) else idx.get("episodes", [])


def cells(d, base_dir):
    base = [e["sum"]["locust"]["rps"] for e in tr.load(base_dir) if e["group"] == "A" and e["scenario"] == "benign_only"]
    brps, by = ta.median(base), defaultdict(list)
    for e in tr.load(d):
        s, rows = e["sum"], e["rows"]
        by[(e["group"], e["policy"], e["rate_limit_pps"], tr.cell_key(e), e.get("ttl"))].append(
            {"p95_ms": s["locust"]["p95_latency_ms"], "availability": ta.availability(rows),
             "benign_lost": ta.benign_lost(s["locust"]["rps"], brps),
             "reduction": ta.reduction(rows, e["attackers"]) if e["scenario"] != "benign_only" else None})
    return by, brps


def inrange(ref, new):
    ref, new = [x for x in ref if x is not None], [x for x in new if x is not None]
    return None if not ref or not new else min(ref) <= st.median(new) <= max(ref)


def compare(name, label, rd, rbase, nd, nbase):
    rc, rb = cells(rd, rbase)
    nc, nb = cells(nd, nbase)
    print(f"\n######## {name}: A mới so với {label} | benign rps nền {label}={rb:.2f}  A mới={nb:.2f}")
    common = [k for k in nc if k in rc]
    print(f"ô chung: {len(common)} | chỉ có ở A mới: {[k[3:] for k in nc if k not in rc]} | chỉ có ở {label}: {[k[3:] for k in rc if k not in nc]}")
    for metric in ("p95_ms", "availability", "benign_lost", "reduction"):
        res, bad = [], []
        for k in common:
            r = inrange([m[metric] for m in rc[k]], [m[metric] for m in nc[k]])
            if r is None:
                continue
            res.append(r)
            if not r:
                rv, nv = [m[metric] for m in rc[k] if m[metric] is not None], [m[metric] for m in nc[k] if m[metric] is not None]
                bad.append((k, min(rv), max(rv), st.median(nv)))
        print(f"\n[{metric}] trung vị A mới trong dải {label}: {sum(res)}/{len(res)} ô")
        for k, lo, hi, med in bad:
            print(f"    LỆCH {k[0]} {k[1]} rl={k[2]} ttl={k[4]} {k[3]}: {label} {lo:.3f}..{hi:.3f} | A mới trung vị {med:.3f}")
    for metric in ("p95_ms", "benign_lost"):
        rs = [max(v) - min(v) for k in common if len(v := [m[metric] for m in rc[k] if m[metric] is not None]) > 1]
        ns = [max(v) - min(v) for k in common if len(v := [m[metric] for m in nc[k] if m[metric] is not None]) > 1]
        if rs and ns:
            print(f"nhiễu {metric}: độ rộng trung vị 3 lượt {label} {st.median(rs):.3f} | A mới {st.median(ns):.3f}")


def section(text, head):
    out, on = [], False
    for ln in text.splitlines():
        if ln.startswith("== "):
            on = ln.startswith("== " + head)
        if on:
            out.append(ln)
    return "\n".join(out)


for label, E in (("A cũ", OLD), ("B (Kali)", KAL)):
    compare("PROBE (đợt D)", label, E["probe"], E["sweep"], NEW["probe"], NEW_BASE)
    compare("TTL-TEST", label, E["ttl"], E["sweep"], NEW["ttl"], NEW_BASE)

print("\n[3] Mức rate-limit chọn (K4) và mitigation theo request (đợt D)")
for tag, d, bd in (("A cũ probe", OLD["probe"], OLD["sweep"]), ("B (Kali) probe", KAL["probe"], KAL["sweep"]), ("A mới probe", NEW["probe"], NEW_BASE)):
    print(f"--- {tag}\n" + section(tr.report(d, bd), "K4"))
print("\n[4] TTL-test: mitigation theo TTL")
for tag, d, bd in (("A cũ ttl", OLD["ttl"], OLD["sweep"]), ("B (Kali) ttl", KAL["ttl"], KAL["sweep"]), ("A mới ttl", NEW["ttl"], NEW_BASE)):
    t = tr.report(d, bd)
    print(f"--- {tag}\n" + "\n".join(ln for ln in t.splitlines() if ("ttl=" in ln and "mitigation" not in ln.lower()) or ln.startswith("rate=")))

print("\n[6] Thời gian và hợp lệ")
for stage, E in (("probe", ("probe",)), ("ttl", ("ttl",))):
    for tag, D in (("A cũ", OLD), ("B (Kali)", KAL), ("A mới", NEW)):
        it = raw_index(D[stage])
        tot = sum(e["wall_s"] for e in it)
        bad = [(e["tag"], e["returncode"], e["power_before"], e["power_after"]) for e in it if not e["valid"]]
        print(f"  {stage:5s} {tag:9s}: {len(it):3d} episode, tổng {tot:7.0f} s = {tot / 3600:5.2f} h, trung bình {tot / len(it):6.1f} s, hợp lệ {sum(1 for e in it if e['valid'])}/{len(it)} | không hợp lệ: {bad or 'không có'}")
