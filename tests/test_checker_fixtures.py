"""Checker độc lập trên fixture ruleset nftables VIẾT TAY (tests/fixtures/nft/).

Kỳ vọng nằm trong `<tên>.expected.json`, viết tay trước khi chạy checker, không lấy từ shield.
File này không import `shield/`. Nếu một test ở đây hỏng thì báo nhóm, không sửa kỳ vọng cho khớp code.
"""
import ast
import json
from pathlib import Path

import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import NftParseError, parse_ruleset

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "nft"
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
    assert inputs == set(CASES) and len(CASES) >= 13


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
                parse_ruleset(data)
        return

    if "parse" in exp:
        rules = parse_ruleset(data)
        got = [{"key": r.key, "kind": r.kind, "sources": list(r.sources), "comment": r.comment,
                "managed": (r.comment or "").startswith(checker.managed_tag)} for r in rules]
        e = exp["parse"]
        assert got == e["rules"]
        assert len(got) == e["n_rules"]
        assert sum(g["managed"] for g in got) == e["n_managed"]
        assert sum(not g["managed"] for g in got) == e["n_unmanaged"]

    if "rule_age" in exp:
        rep = checker.rule_age_report(_snapshots(data))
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
    rules = parse_ruleset(data)
    assert sorted(lab["managed"]) == sorted(r.key for r in rules if (r.comment or "").startswith("saferl:"))
    for slot, ip in topo.items():
        assert sorted(lab["would_remove"][slot]) == sorted(r.key for r in rules if ip in r.sources)
    assert exp["sc4"]["unmanaged_rule"] in lab["would_remove"][exp["sc4"]["unmanaged_slot"]]
    assert exp["sc4"]["unmanaged_rule"] not in lab["managed"]


def test_file_test_nay_khong_import_shield():
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    mods = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + \
           [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    assert not any(m and m.split(".")[0] == "shield" for m in mods)
