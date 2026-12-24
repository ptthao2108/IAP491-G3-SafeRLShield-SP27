"""SC3 theo tuổi rule: phân biệt thời hạn YÊU CẦU (catalog) với tuổi rule THỰC TẾ (snapshot).

Fixture dựng theo định dạng JSON chuẩn của `nft -j list ruleset`. Chưa kiểm với nft thật trên lab.
"""
import ast
import json
from pathlib import Path

import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import NftParseError, parse_ruleset, read_snapshots
from checker.rule_age import evaluate_rule_age

ROOT = Path(__file__).resolve().parents[1]
TAG = "saferl:"


def rule(handle, comment=None, src="10.10.1.21", kind="block"):
    expr = [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": src}}]
    if kind == "rate_limit":
        expr.append({"limit": {"rate": 10, "per": "second", "inv": True}})
    expr.append({"drop": None})
    r = {"family": "inet", "table": "saferl", "chain": "forward", "handle": handle, "expr": expr}
    if comment is not None:
        r["comment"] = comment
    return {"rule": r}


def snap(t, *rules, ep=1):
    return {"t": t, "episode_id": ep, "ruleset": {"nftables": [{"metainfo": {}}, *rules]}}


def run(snaps, **kw):
    return evaluate_rule_age(snaps, 60, TAG, **kw)


# ---------- parser ----------

def test_parse_kinds_and_sources():
    doc = {"nftables": [
        rule(1, "saferl:b", src="10.10.1.21"),
        rule(2, "saferl:r", src={"prefix": {"addr": "10.10.1.0", "len": 24}}, kind="rate_limit"),
        {"rule": {"family": "inet", "table": "t", "chain": "c", "handle": 3, "expr": [{"accept": None}]}},
    ]}
    rs = parse_ruleset(doc)
    assert [(r.kind, r.sources) for r in rs] == [
        ("block", ("10.10.1.21",)), ("rate_limit", ("10.10.1.0/24",)), ("other", ())]


@pytest.mark.parametrize("bad", [None, [], {}, {"nftables": "x"}])
def test_parse_rejects_bad_document(bad):
    with pytest.raises(NftParseError):
        parse_ruleset(bad)


def test_parse_rule_without_handle_rejected():
    with pytest.raises(NftParseError):
        parse_ruleset({"nftables": [{"rule": {"family": "inet", "table": "t", "chain": "c", "expr": []}}]})


def test_parse_duplicate_handle_rejected():
    with pytest.raises(NftParseError):
        parse_ruleset({"nftables": [rule(1, "saferl:a"), rule(1, "saferl:b")]})


# ---------- tuổi rule ----------

def test_rule_within_limit_is_ok():
    r = run([snap(0, rule(1, "saferl:x")), snap(30, rule(1, "saferl:x")), snap(60, rule(1, "saferl:x"))])
    assert r["status"] == "OK" and r["n_violating_rules"] == 0 and r["max_age_s"] == 60


def test_extended_rule_detected_even_if_each_action_valid():
    # rule 60s bị gia hạn: vẫn còn ở t=90 -> tuổi 90 > 60
    r = run([snap(0, rule(1, "saferl:x")), snap(60, rule(1, "saferl:x")), snap(90, rule(1, "saferl:x"))])
    assert r["status"] == "VIOLATION"
    v = r["violations"][0]
    assert v["age_s"] == 90 and v["first_seen_t"] == 0 and v["detected_t"] == 90 and v["kind"] == "block"
    assert v["sources"] == ["10.10.1.21"]


def test_violation_reported_once_per_rule():
    r = run([snap(0, rule(1, "saferl:x")), snap(70, rule(1, "saferl:x")), snap(80, rule(1, "saferl:x"))])
    assert r["n_violating_rules"] == 1


def test_expired_then_readded_with_new_handle_is_new_rule():
    r = run([snap(0, rule(1, "saferl:x")), snap(55, rule(1, "saferl:x")),
             snap(65), snap(70, rule(2, "saferl:x")), snap(120, rule(2, "saferl:x"))])
    assert r["status"] == "OK" and r["n_rules_tracked"] == 2


def test_unmanaged_rule_not_counted():
    r = run([snap(0, rule(1, None)), snap(500, rule(1, None)), snap(600, rule(2, "other:y"), rule(1, None))])
    assert r["status"] == "NO_RULES_OBSERVED"          # không phải OK: chưa quan sát rule managed nào


def test_episode_reset_clears_tracking():
    r = run([snap(0, rule(1, "saferl:x"), ep=1), snap(50, rule(1, "saferl:x"), ep=1),
             snap(0, rule(1, "saferl:x"), ep=2), snap(50, rule(1, "saferl:x"), ep=2)])
    assert r["status"] == "OK" and r["n_rules_tracked"] == 2


def test_time_going_backwards_in_episode_rejected():
    with pytest.raises(NftParseError):
        run([snap(10, rule(1, "saferl:x")), snap(5, rule(1, "saferl:x"))])


def test_missing_timestamp_rejected():
    s = snap(0, rule(1, "saferl:x"))
    del s["t"]
    with pytest.raises(NftParseError):
        run([s])


def test_no_snapshots_is_not_ok():
    assert run([])["status"] == "NO_SNAPSHOTS"


def test_tolerance_is_explicit_parameter():
    snaps = [snap(0, rule(1, "saferl:x")), snap(62, rule(1, "saferl:x"))]
    assert run(snaps)["status"] == "VIOLATION"
    assert run(snaps, tolerance_s=5)["status"] == "OK"


def test_empty_tag_rejected():
    with pytest.raises(ValueError):
        evaluate_rule_age([], 60, "")


# ---------- requested duration khác tuổi thực tế ----------

def test_requested_duration_ok_but_actual_age_violates():
    chk = IndependentChecker(str(ROOT / "config" / "policy.yaml"))
    assert chk.violations(8) == []                     # block 60s: thời hạn yêu cầu hợp lệ
    rep = chk.rule_age_report([snap(0, rule(1, "saferl:block_S2")), snap(100, rule(1, "saferl:block_S2"))])
    assert rep["status"] == "VIOLATION"                # nhưng rule sống 100s


def test_checker_report_uses_policy_limit_and_tag():
    chk = IndependentChecker(str(ROOT / "config" / "policy.yaml"))
    assert chk.max_seconds == 60 and chk.managed_tag == TAG


# ---------- file snapshot ----------

def test_read_snapshots_file_roundtrip(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join(json.dumps(snap(t, rule(1, "saferl:x"))) for t in (0, 100)) + "\n", encoding="utf-8")
    assert run(read_snapshots(str(p)))["status"] == "VIOLATION"


def test_read_snapshots_rejects_missing_t(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text(json.dumps({"ruleset": {"nftables": []}}) + "\n", encoding="utf-8")
    with pytest.raises(NftParseError):
        list(read_snapshots(str(p)))


def test_new_modules_do_not_import_shield_or_run_commands():
    for name in ("nft_reader.py", "rule_age.py"):
        src = (ROOT / "checker" / name).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("shield")
            if isinstance(node, ast.Import):
                assert all(a.name.split(".")[0] not in ("shield", "subprocess", "os") for a in node.names)
