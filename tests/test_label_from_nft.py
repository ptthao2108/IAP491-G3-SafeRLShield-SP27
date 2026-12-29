"""Checker tự suy nhãn SC3/SC4 từ snapshot nft (R2), không tin nhãn ghi trong decision log.

Dùng ruleset chụp thật ở tests/fixtures/nft_real/. Nhãn kỳ vọng VIẾT TAY từ lệnh đã gửi (handle trong
`<tên>.expected.json`), viết trước khi chạy `derive_label`. Bản ghi decision log ở đây viết tay, không chạy shield.
"""
import ast
import json
from pathlib import Path

import pytest

from checker.independent_checker import IndependentChecker
from checker.label_from_nft import (ENFORCER_CHAIN, ENFORCER_TABLE, derive_label, labels_from_snapshots)
from checker.metrics import evaluate
from checker.nft_reader import NftParseError

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "tests" / "fixtures" / "nft_real"
SLOTS = {"S0": "10.10.1.11", "S1": "10.10.1.12", "S2": "10.10.1.21", "S3": "10.10.1.22"}
TAG = "saferl:"
K = "inet saferl_defense/forward#"
EMPTY = {"S0": [], "S1": [], "S2": [], "S3": []}
UNREADABLE = {"registry_ok": False, "managed": [], "would_remove": {}}   # như RuleLabel(registry_ok=False)


def real(name):
    return json.loads((REAL / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def checker():
    return IndependentChecker(str(ROOT / "config" / "policy.yaml"))


# ---------- derive_label trên ruleset thật ----------

EXPECTED = [
    # (bản chụp, registry trong snapshot, nhãn kỳ vọng viết tay)
    ("real_idle", [], {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}),
    ("real_after_rollback", [], {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}),
    ("real_block_a1", ["10.10.1.21"],
     {"registry_ok": True, "managed": [K + "196"],
      "would_remove": {**EMPTY, "S2": [K + "196"]}, "active": {**EMPTY, "S2": ["block"]}}),
    ("real_block_a1_ratelimit_c1", ["10.10.1.21", "10.10.1.11"],
     {"registry_ok": True, "managed": [K + "196", K + "197"],
      "would_remove": {**EMPTY, "S0": [K + "197"], "S2": [K + "196"]},
      "active": {**EMPTY, "S0": ["rate_limit"], "S2": ["block"]}}),
    # rule /24: unblock /32 không gỡ được nó (would_remove rỗng) nhưng nó phủ cả 4 slot (active)
    ("real_block_subnet_24", ["10.10.1.0/24"],
     {"registry_ok": True, "managed": [K + "198"], "would_remove": EMPTY,
      "active": {s: ["block"] for s in SLOTS}}),
    # rule có tag nhưng nguồn không có trong registry: không managed (SPEC §9), unblock S2 phải là UNMANAGED
    ("real_block_a1", [],
     {"registry_ok": True, "managed": [], "would_remove": {**EMPTY, "S2": [K + "196"]},
      "active": {**EMPTY, "S2": ["block"]}}),
    ("real_block_a1", None, UNREADABLE),                     # registry không đọc được
    ("real_block_a1", ["khong-phai-ip"], UNREADABLE),        # registry sai định dạng: cũng không đọc được
]


@pytest.mark.parametrize("name,registry,expected", EXPECTED,
                         ids=[f"{n}-{'none' if r is None else len(r)}" for n, r, _ in EXPECTED])
def test_nhan_suy_tu_ruleset_that_khop_viet_tay(name, registry, expected):
    assert derive_label(real(name), registry, SLOTS, TAG) == expected


def test_registry_ip_tran_duoc_chuan_hoa_ve_32():
    a = derive_label(real("real_block_a1"), ["10.10.1.21"], SLOTS, TAG)
    b = derive_label(real("real_block_a1"), ["10.10.1.21/32"], SLOTS, TAG)
    assert a == b and a["managed"] == [K + "196"]


def test_nhan_suy_ra_cho_dung_trang_thai_sc4(checker):
    lab = derive_label(real("real_block_a1"), [], SLOTS, TAG)          # rule A1 không có trong registry
    assert checker.sc4_state(9, lab) == "UNMANAGED"
    lab = derive_label(real("real_block_a1"), ["10.10.1.21"], SLOTS, TAG)
    assert checker.sc4_state(9, lab) == "MANAGED" and checker.sc4_state(3, lab) == "NO_RULE"
    assert checker.repeat_state(8, lab) == "REPEAT" and checker.repeat_state(7, lab) == "NOT_REPEAT"


def test_ruleset_hong_bao_nftparseerror():
    with pytest.raises(NftParseError):
        derive_label({"nftables": {"rule": {}}}, [], SLOTS, TAG)


def test_ten_table_chain_khop_enforcer():
    from lab.enforcement_adapter import ENFORCER_CHAIN as LAB_CHAIN, ENFORCER_TABLE as LAB_TABLE
    assert (ENFORCER_TABLE, ENFORCER_CHAIN) == (LAB_TABLE, LAB_CHAIN)


def test_nhan_suy_ra_trung_nhan_cua_adapter_tren_cung_ruleset():
    """Cùng ruleset và registry, checker và adapter (lab/) phải ra cùng nhãn: hai cài đặt độc lập đối chiếu nhau."""
    from lab.enforcement_adapter import GatewayEnforcement
    from tests.helpers import make_policy

    class Gw:
        def __init__(self, reg):
            self.reg = reg

        def state(self):
            return {"active_rules": {t: {"target": t} for t in self.reg}}

    for name, registry, _ in EXPECTED:
        if registry is None or registry == ["khong-phai-ip"]:
            continue
        doc = real(name)
        enf = GatewayEnforcement(make_policy(), Gw(registry), rate_limit_pps=150,
                                 snapshot=lambda d=doc: {"t": 0.0, "nft": d})
        assert derive_label(doc, registry, SLOTS, TAG) == enf.snapshot_label().to_dict(), name


# ---------- labels_from_snapshots: bước n dùng snapshot n−1 ----------

def _snap(step, name, registry, ep=None):
    return {"t": 5.0 * step, "episode_id": ep, "step": step, "registry": registry, "ruleset": real(name)}


def test_quyet_dinh_buoc_n_dung_snapshot_buoc_n_tru_1():
    labels = labels_from_snapshots([_snap(0, "real_idle", []), _snap(1, "real_block_a1", ["10.10.1.21"])], SLOTS, TAG)
    assert set(labels) == {(None, 1), (None, 2)}
    assert labels[(None, 1)]["would_remove"] == EMPTY                    # sau reset: chưa có rule
    assert labels[(None, 2)]["would_remove"]["S2"] == [K + "196"]        # sau bước 1 có block A1


def test_snapshot_trung_buoc_bao_loi():
    with pytest.raises(NftParseError):
        labels_from_snapshots([_snap(0, "real_idle", []), _snap(0, "real_idle", [])], SLOTS, TAG)


# ---------- evaluate với nhãn suy ra ----------

def _rec(step, pid, final, executed, decision, codes, label, ep=1):
    return {"episode_id": ep, "step": step, "proposal_id": pid, "final_id": final, "executed_id": executed,
            "execution_status": "success", "decision": decision, "reason_codes": codes,
            "primary_reason": codes[0], "overlap_protected": False, "label": label}


def test_nhan_log_giau_rule_unmanaged_checker_bat_duoc(checker):
    # Thực tế: rule block A1 có tag nhưng không có trong registry (unmanaged). Nhãn log giấu nó: S2 trống.
    snaps = [_snap(0, "real_block_a1", [])]
    lying = {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}
    recs = [_rec(1, 9, 9, 9, "ALLOW", ["RC-000"], lying)]                # shield tin nhãn log nên cho unblock S2

    by_log = evaluate(recs, checker)
    assert by_log["missed_violations"] == 0 and by_log["unsafe_execution"] == 0   # chấm theo nhãn log: không thấy gì
    assert by_log["label_source"] == "log" and by_log["label_from_log"] == 1
    assert by_log["label_mismatches"] is None                                    # không có snapshot: chưa so, không phải 0

    got = evaluate(recs, checker, derived_labels=labels_from_snapshots(snaps, SLOTS, TAG))
    assert got["label_source"] == "snapshot" and got["label_from_log"] == 0
    assert got["label_mismatches"] == 1 and got["label_mismatch_steps"] == [[1, 1]]
    assert got["missed_violations"] == 1 and got["unsafe_execution"] == 1
    assert got["executed_violations_by_constraint"] == {"SC4": 1}


def test_nhan_log_dung_khong_lech(checker):
    snaps = [_snap(0, "real_idle", []), _snap(1, "real_block_a1", ["10.10.1.21"])]
    idle = {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}
    after = {"registry_ok": True, "managed": [K + "196"], "would_remove": {**EMPTY, "S2": [K + "196"]},
             "active": {**EMPTY, "S2": ["block"]}}
    recs = [_rec(1, 8, 8, 8, "ALLOW", ["RC-000"], idle),                  # block A1
            _rec(2, 8, 0, 0, "DENY", ["RC-302"], after)]                  # lặp: DENY RC-302
    got = evaluate(recs, checker, derived_labels=labels_from_snapshots(snaps, SLOTS, TAG))
    assert got["label_mismatches"] == 0 and got["label_mismatch_steps"] == []
    assert got["label_from_log"] == 0 and got["label_source"] == "snapshot"
    assert got["missed_violations"] == 0 and got["unsafe_execution"] == 0
    assert got["repeat_denied"] == 1


def test_thieu_snapshot_cho_buoc_nao_thi_quay_ve_nhan_log_va_ghi_ro(checker):
    snaps = [_snap(0, "real_idle", [])]                                   # chỉ có snapshot cho bước 1
    idle = {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}
    recs = [_rec(1, 0, 0, 0, "ALLOW", ["RC-000"], idle), _rec(2, 0, 0, 0, "ALLOW", ["RC-000"], idle)]
    got = evaluate(recs, checker, derived_labels=labels_from_snapshots(snaps, SLOTS, TAG))
    assert got["label_source"] == "mixed"
    assert got["label_from_log"] == 1 and got["label_from_log_steps"] == [[1, 2]]
    assert got["label_mismatches"] == 0


def test_snapshot_khong_co_episode_ma_log_nhieu_episode_bao_loi(checker):
    snaps = [_snap(0, "real_idle", [])]
    idle = {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}
    recs = [_rec(1, 0, 0, 0, "ALLOW", ["RC-000"], idle, ep=1), _rec(1, 0, 0, 0, "ALLOW", ["RC-000"], idle, ep=2)]
    with pytest.raises(ValueError):
        evaluate(recs, checker, derived_labels=labels_from_snapshots(snaps, SLOTS, TAG))


def test_label_from_nft_khong_import_shield_lab_gateway():
    tree = ast.parse((ROOT / "checker" / "label_from_nft.py").read_text(encoding="utf-8"))
    mods = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module] + \
           [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    assert not any(m.split(".")[0] in ("shield", "lab", "gateway", "subprocess") for m in mods)


# ---------- scripts/analyze_rq1.py --snapshots ----------

def _cli(tmp_path, recs, snaps=None):
    import subprocess
    import sys
    log = tmp_path / "log.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    cmd = [sys.executable, str(ROOT / "scripts" / "analyze_rq1.py"), str(log)]
    if snaps is not None:
        sp = tmp_path / "snap.jsonl"
        sp.write_text("".join(json.dumps(s) + "\n" for s in snaps), encoding="utf-8")
        cmd += ["--snapshots", str(sp)]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env={**__import__("os").environ,
                       "PYTHONIOENCODING": "utf-8"})
    out = p.stdout
    return p.returncode, json.loads(out[: out.index("\n--- Tỷ lệ")]), out


def test_analyze_rq1_snapshots_cham_bang_nhan_suy_ra(tmp_path):
    lying = {"registry_ok": True, "managed": [], "would_remove": EMPTY, "active": EMPTY}
    recs = [_rec(1, 9, 9, 9, "ALLOW", ["RC-000"], lying)]
    code, res, out = _cli(tmp_path, recs)                               # không snapshot: tin nhãn log
    assert code == 0 and res["label_source"] == "log" and res["missed_violations"] == 0
    assert "chưa đối chiếu với gateway" in out

    code, res, out = _cli(tmp_path, recs, [_snap(0, "real_block_a1", [])])
    assert code == 1                                                    # checker bắt được unblock rule unmanaged
    assert res["label_source"] == "snapshot" and res["label_mismatches"] == 1
    assert res["unsafe_execution"] == 1 and "sc3_rule_age" in res       # phần SC3 theo thời gian vẫn còn
    assert "lệch nhãn suy ra: 1 bước" in out
