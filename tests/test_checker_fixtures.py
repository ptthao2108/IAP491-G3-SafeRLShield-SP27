"""Checker độc lập trên fixture ruleset nftables VIẾT TAY (tests/fixtures/nft/), 15 ca: 11 hợp lệ, 4 `broken_*`.

Kỳ vọng nằm trong `<tên>.expected.json`, viết tay trước khi chạy checker, không lấy từ shield.
File này không import `shield/`. Nếu một test ở đây hỏng thì báo nhóm, không sửa kỳ vọng cho khớp code.

Dung sai SC3: `IndependentChecker.rule_age_report` mặc định lấy `sc3_tolerance_seconds` (1,5s) từ policy. Kỳ vọng
của các ca cũ viết với dung sai 0 nên test truyền `tolerance_s` TƯỜNG MINH: lấy từ khóa `tolerance_s` trong mục
`rule_age` của kỳ vọng, không có thì 0. Hai ca `tolerance_block_*` viết cho dung sai 1,5s.
"""
import ast
import json
from pathlib import Path

import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import NftParseError, parse_rules

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "nft"
REAL = ROOT / "tests" / "fixtures" / "nft_real"
CASES = sorted(p.name[: -len(".expected.json")] for p in FIX.glob("*.expected.json"))


def _load(name):
    data = json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))
    exp = json.loads((FIX / f"{name}.expected.json").read_text(encoding="utf-8"))
    return data, exp


def _snapshots(data):
    """Ruleset đơn -> một snapshot t=0, episode 1; danh sách -> giữ nguyên."""
    return data if isinstance(data, list) else [{"t": 0, "episode_id": 1, "ruleset": data}]


@pytest.fixture(scope="module")
def checker():
    return IndependentChecker(str(ROOT / "config" / "policy.yaml"))


def test_moi_fixture_deu_co_file_ky_vong():
    inputs = {p.stem for p in FIX.glob("*.json") if not p.name.endswith(".expected.json")}
    assert inputs == set(CASES) and len(CASES) == 15
    assert len([c for c in CASES if c.startswith("broken_")]) == 4


@pytest.mark.parametrize("name", CASES)
def test_fixture_khop_ky_vong_viet_tay(name, checker):
    data, exp = _load(name)
    assert any(k in exp for k in ("parse", "rule_age", "sc4", "error")), "kỳ vọng rỗng"

    if "error" in exp:
        assert exp["error"] == "NftParseError"
        with pytest.raises(NftParseError):
            if isinstance(data, list):
                checker.rule_age_report(data)
            else:
                parse_rules(data)
        return

    if "parse" in exp:
        rules = parse_rules(data)
        got = [{"key": r.key, "kind": r.kind, "sources": list(r.sources), "comment": r.comment,
                "managed": (r.comment or "").startswith(checker.managed_tag)} for r in rules]
        e = exp["parse"]
        assert got == e["rules"]
        assert len(got) == e["n_rules"]
        assert sum(g["managed"] for g in got) == e["n_managed"]
        assert sum(not g["managed"] for g in got) == e["n_unmanaged"]

    if "rule_age" in exp:
        tol = exp["rule_age"].get("tolerance_s", 0.0)       # dung sai tường minh, không dùng mặc định 1,5s
        rep = checker.rule_age_report(_snapshots(data), tolerance_s=tol)
        assert rep["tolerance_s"] == tol
        for k, v in exp["rule_age"].items():
            assert rep[k] == v, f"{name}: {k} = {rep[k]!r}, kỳ vọng {v!r}"

    if "sc4" in exp:
        lab = exp["sc4"]["label"]
        for aid, state in exp["sc4"]["states"].items():
            assert checker.sc4_state(int(aid), lab) == state, f"{name}: unblock {aid}"
        assert checker.violations(3, lab) == ["SC4"]


def test_nhan_sc4_viet_tay_khop_voi_ruleset():
    """Nhãn viết tay của ca stress phải mô tả đúng ruleset: rule managed theo tag, would_remove theo IP nguồn."""
    data, exp = _load("stress_sc4_unmanaged_preinstalled")
    lab = exp["sc4"]["label"]
    topo = json.loads((ROOT / "config" / "topology.json").read_text(encoding="utf-8"))["slots"]
    rules = parse_rules(data)
    assert sorted(lab["managed"]) == sorted(r.key for r in rules if (r.comment or "").startswith("saferl:"))
    for slot, ip in topo.items():
        assert sorted(lab["would_remove"][slot]) == sorted(r.key for r in rules if f"{ip}/32" in r.sources)
    assert exp["sc4"]["unmanaged_rule"] in lab["would_remove"][exp["sc4"]["unmanaged_slot"]]
    assert exp["sc4"]["unmanaged_rule"] not in lab["managed"]


def test_file_test_nay_khong_import_shield():
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    mods = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + \
           [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    assert not any(m and m.split(".")[0] == "shield" for m in mods)


# Lý do mong đợi của từng ca hỏng (viết tay): ném đúng NftParseError nhưng sai lý do thì fixture không còn kiểm điều nó định kiểm.
BROKEN_REASON = {
    "broken_duplicate_handle": "trùng rule",
    "broken_missing_handle": "handle",
    "broken_not_list": "danh sách",
    "broken_time_decreasing": "thời gian giảm",
}


@pytest.mark.parametrize("name", sorted(BROKEN_REASON))
def test_fixture_hong_bao_nftparseerror_dung_ly_do(name, checker):
    data, _ = _load(name)
    with pytest.raises(NftParseError, match=BROKEN_REASON[name]):
        checker.rule_age_report(data, tolerance_s=0) if isinstance(data, list) else parse_rules(data)


def _saferl_chains(ruleset):
    """(family, table, chain) của mọi rule có tag saferl: và các chain hook forward khai báo trong ruleset."""
    objs = ruleset["nftables"]
    rules = {(o["rule"]["family"], o["rule"]["table"], o["rule"]["chain"]) for o in objs
             if "rule" in o and (o["rule"].get("comment") or "").startswith("saferl:")}
    hooks = {(o["chain"]["family"], o["chain"]["table"], o["chain"]["name"]) for o in objs
             if "chain" in o and o["chain"].get("hook") == "forward"}
    return rules, hooks


def test_fixture_viet_tay_cung_table_chain_voi_ban_chup_that():
    """Rule managed của fixture viết tay nằm đúng chỗ rule thật của enforcer: `inet saferl_defense`, chain `forward` hook forward."""
    real_rules = set()
    for p in REAL.glob("*.json"):
        if not p.name.endswith(".expected.json"):
            r, _ = _saferl_chains(json.loads(p.read_text(encoding="utf-8")))
            real_rules |= r
    assert real_rules == {("inet", "saferl_defense", "forward")}
    for name in CASES:
        data, _ = _load(name)
        if name == "broken_not_list":
            continue                                   # cố ý sai: 'nftables' không phải danh sách
        for rs in (s["ruleset"] for s in data) if isinstance(data, list) else [data]:
            rules, hooks = _saferl_chains(rs)
            assert rules <= real_rules, name
            assert ("inet", "saferl_defense", "forward") in hooks, f"{name}: thiếu khai báo chain forward"


_CHAIN = {"chain": {"family": "inet", "table": "saferl_defense", "name": "forward", "handle": 1,
                    "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}


def _rule(**over):
    raw = {"family": "inet", "table": "saferl_defense", "chain": "forward", "handle": 5, "comment": "saferl:block_ip",
           "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                               "right": "10.10.1.21"}}, {"drop": None}]}
    raw.update(over)
    return {"rule": {k: v for k, v in raw.items() if v is not ...}}


@pytest.mark.parametrize("ruleset", [
    {"nftables": [_CHAIN, _rule(expr=...)]},                                   # rule thiếu 'expr'
    {"nftables": [_CHAIN, _rule(family=...)]},                                 # rule thiếu 'family'
    {"nftables": [{"chain": {"table": "saferl_defense", "name": "forward", "hook": "forward"}}, _rule()]},  # chain thiếu family
    {"nftables": [_CHAIN, "khong-phai-doi-tuong"]},                            # phần tử không phải dict
    {"nftables": [_CHAIN, _rule(expr=[{"match": {"op": "==", "right": "10.10.1.21"}}, {"drop": None}])]},  # match thiếu 'left'
    {"nftables": [_CHAIN, _rule(expr=[{}, {"drop": None}])]},                  # biểu thức rỗng
    {"nftables": [_CHAIN, _rule(expr="drop")]},                                # expr không phải danh sách
], ids=["thieu_expr", "thieu_family", "chain_thieu_family", "khong_phai_dict", "match_thieu_left",
        "bieu_thuc_rong", "expr_la_chuoi"])
def test_parser_dau_vao_sai_bao_nftparseerror_khong_loi_tho(ruleset):
    with pytest.raises(NftParseError):
        parse_rules(ruleset)


def test_boc_loi_khong_doi_ket_qua_voi_dau_vao_hop_le():
    (r,) = parse_rules({"nftables": [_CHAIN, _rule()]})
    assert (r.key, r.kind, r.src, r.dst) == ("inet saferl_defense/forward#5", "block", "10.10.1.21/32", None)
