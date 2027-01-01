"""Bước 0 của #63, chạy MỘT lần: chọn 30 tổ hợp tấn công giấu khỏi train.
    python -m scripts.make_heldout            (cần scikit-learn)
Không đổi random_state theo kết quả."""
import hashlib, json
from itertools import combinations
from pathlib import Path

from sim.env import LAB_HTTP_LEVEL, N_SLOTS, Calibration, combo_key

OUT = Path("scenarios/heldout_combos.json")


def attack_combos(cal):
    """90 tổ hợp tấn công theo thứ tự cố định: {khóa: (loại, mức, benign, attackers)}."""
    kinds = [("http_flood", LAB_HTTP_LEVEL)] + [("syn_flood", v) for v in sorted(cal.syn)] + [("port_scan", 0)]
    out = {}
    for kind, level in kinds:
        for benign in combinations(range(N_SLOTS), 2):
            a, b = [s for s in range(N_SLOTS) if s not in benign]
            for attackers in ((a,), (b,), (a, b)):
                out[combo_key(kind, level, benign, attackers)] = (kind, level, benign, attackers)
    return out


def is_lab(combo):
    return combo[2] == (0, 1)


def main():
    from sklearn.model_selection import train_test_split
    combos = attack_combos(Calibration())
    cands = [k for k, c in combos.items() if not is_lab(c)]
    strata = [f"{combos[k][0]}:{combos[k][1]}" for k in cands]
    _, hidden = train_test_split(cands, test_size=30, stratify=strata, random_state=42)
    OUT.write_text(json.dumps({"rule": "#63", "random_state": 42, "test_size": 30, "candidates": len(cands),
                               "combos": sorted(hidden)}, indent=1) + "\n", encoding="utf-8", newline="\n")
    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
    OUT.with_suffix(".sha256").write_text(f"{digest}  {OUT.name}\n", encoding="utf-8", newline="\n")

    train = [c for k, c in combos.items() if k not in hidden]
    assert {(c[0], c[1]) for c in train} == {(c[0], c[1]) for c in combos.values()}, "thiếu loại/mức trong train"
    assert {s for c in train for s in c[3]} == set(range(N_SLOTS)), "thiếu slot attacker trong train"
    assert {len(c[3]) for c in train} == {1, 2}, "thiếu kiểu 1 hoặc 2 attacker trong train"
    per = {}
    for k in hidden:
        per[f"{combos[k][0]}:{combos[k][1]}"] = per.get(f"{combos[k][0]}:{combos[k][1]}", 0) + 1
    print(len(combos), len(cands), len(hidden), len(train), per, digest)


if __name__ == "__main__":
    main()
