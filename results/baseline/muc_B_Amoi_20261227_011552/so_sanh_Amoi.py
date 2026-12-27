"""So sánh mục B của A mới với A cũ (Windows, bỏ internal, TTL 30) và B (Kali), theo quy tắc 1 của tieu_chi_so_sanh_vm.txt:
trung vị của A mới nằm trong [min, max] của 3 lượt bên kia thì "trong dải", ngược lại "lệch".
Chạy từ gốc repo: python -X utf8 so_sanh_Amoi.py > so_sanh_Amoi.txt. Chỉ đọc file trong results/baseline; không gọi Docker."""
import io, os, re, sys

ROOT = "d:/IAP491_SafeRL/IAP491-G3-SafeRLShield-SP27"
os.chdir(ROOT)
B = ROOT + "/results/baseline/"
DIRS = {"A cũ": B + "muc_B_20261225_000808", "B (Kali)": B + "muc_B_vm_20261226_072329", "A mới": B + "muc_B_Amoi_20261227_011552"}

src = open(DIRS["A cũ"] + "/tong_hop.py", encoding="utf-8").read()
old = '''def rng(xs, d=0):
    xs = [x for x in xs if x is not None]
    return "-" if not xs else f"{min(xs):.{d}f}..{max(xs):.{d}f}"'''
new = '''def rng(xs, d=0):
    xs = [x for x in xs if x is not None]
    return "-" if not xs else f"{min(xs):.{d}f}..{max(xs):.{d}f}~{sorted(xs)[len(xs)//2] if len(xs)%2 else (sorted(xs)[len(xs)//2-1]+sorted(xs)[len(xs)//2])/2:.{d}f}"'''
assert old in src
src = src.replace(old, new)


def run_B(outdir):
    buf, old_out = io.StringIO(), sys.stdout
    sys.stdout = buf
    try:
        exec(compile(src, "tong_hop.py", "exec"), {"__file__": os.path.join(outdir, "tong_hop.py"), "__name__": "__main__"})
    finally:
        sys.stdout = old_out
    return buf.getvalue()


out = {k: run_B(v) for k, v in DIRS.items()}
for k, v in out.items():
    print(f"######## {k}  ({DIRS[k]})\n{v}")

cols = ["avail", "benign_p95_ms", "mat_%", "probe_p95", "conn/s", "atk_cpu", "tel_max_s"]
PHASES = ("idle", "benign", "http_flood_c100", "http_flood_c200", "http_flood_c400", "port_scan", "syn_500", "syn_2000", "syn_max")


def table(text):
    return {l.split()[0]: l.split() for l in text.splitlines()
            if len(l.split()) > 5 and l.split()[0] in PHASES and l.split()[1].isdigit()}


def parse(tok):
    m = re.match(r"(-?[\d.]+)\.\.(-?[\d.]+)~(-?[\d.]+)", tok)
    return (float(m[1]), float(m[2]), float(m[3])) if m else None


T = {k: table(v) for k, v in out.items()}
for ref in ("A cũ", "B (Kali)"):
    tot_in = tot = 0
    lech = []
    for ph in T[ref]:
        for ci, cname in enumerate(cols, start=2):
            r = parse(T[ref][ph][ci]) if len(T[ref][ph]) > ci else None
            n = parse(T["A mới"][ph][ci]) if ph in T["A mới"] and len(T["A mới"][ph]) > ci else None
            if not r or not n:
                continue
            tot += 1
            ok = r[0] <= n[2] <= r[1]
            tot_in += ok
            if not ok:
                lech.append(f"    LỆCH {ph:16s} {cname:14s} {ref} {r[0]}..{r[1]} | A mới trung vị {n[2]} (A mới {n[0]}..{n[1]})")
    print(f"\n[quy tắc 1] trung vị A mới trong [min,max] của {ref}: {tot_in}/{tot}")
    print("\n".join(lech))
