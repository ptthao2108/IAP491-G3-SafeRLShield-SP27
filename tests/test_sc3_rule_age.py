"""SC3 theo THỜI GIAN MÁY BỊ CHẶN LIÊN TỤC (theo máy và loại hành động).

Fixture dựng theo định dạng JSON chuẩn của `nft -j list ruleset`. Chưa kiểm với nft thật trên lab.
"""
import ast
import json
from pathlib import Path

import pytest

from checker.independent_checker import IndependentChecker
from checker.nft_reader import NftParseError, parse_rules, read_snapshots
from checker.rule_age import evaluate_rule_age

ROOT = Path(__file__).resolve().parents[1]
TAG = "saferl:"
MACHINES = {"S0": "10.10.1.11", "S1": "10.10.1.12", "S2": "10.10.1.21", "S3": "10.10.1.22"}
A1 = "10.10.1.21"
FORWARD_CHAIN = {"chain": {"family": "inet", "table": "saferl", "name": "forward", "handle": 1,
                          "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}


def rule(handle, comment="saferl:x", src=A1, kind="block"):
    expr = []
    if src is not None:
        expr.append({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": src}})
    if kind == "rate_limit":
        expr.append({"limit": {"rate": 10, "per": "second", "inv": True}})
    expr.append({"drop": None})
    r = {"family": "inet", "table": "saferl", "chain": "forward", "handle": handle, "expr": expr}
    if comment is not None:
        r["comment"] = comment
    return {"rule": r}


def snap(t, *rules, ep=1):
    return {"t": t, "episode_id": ep, "ruleset": {"nftables": [{"metainfo": {}}, FORWARD_CHAIN, *rules]}}


def run(snaps, **kw):
    return evaluate_rule_age(snaps, 60, TAG, MACHINES, **kw)


# ---------- parser ----------

def test_parse_kinds_and_sources():
    # parser chỉ trả rule chặn gói; nguồn được chuẩn hóa về CIDR; rule chỉ accept thì bỏ qua có chủ đích
    doc = {"nftables": [
        FORWARD_CHAIN,
        rule(1, "saferl:b", src=A1),
        rule(2, "saferl:r", src={"prefix": {"addr": "10.10.1.0", "len": 24}}, kind="rate_limit"),
        {"rule": {"family": "inet", "table": "saferl", "chain": "forward", "handle": 3, "expr": [{"accept": None}]}},
    ]}
    rs = parse_rules(doc)
    assert [(r.kind, r.sources) for r in rs] == [("block", (A1 + "/32",)), ("rate_limit", ("10.10.1.0/24",))]


@pytest.mark.parametrize("bad", [None, [], {}, {"nftables": "x"}])
def test_parse_rejects_bad_document(bad):
    with pytest.raises(NftParseError):
        parse_rules(bad)


def test_parse_rule_without_handle_rejected():
    with pytest.raises(NftParseError):
        parse_rules({"nftables": [FORWARD_CHAIN, {"rule": {"family": "inet", "table": "saferl", "chain": "forward",
                                                           "expr": [{"drop": None}]}}]})


def test_parse_duplicate_handle_rejected():
    with pytest.raises(NftParseError):
        parse_rules({"nftables": [FORWARD_CHAIN, rule(1), rule(1)]})


# ---------- thời gian máy bị chặn liên tục ----------

def test_block_within_limit_is_ok():
    r = run([snap(0, rule(1)), snap(30, rule(1)), snap(60, rule(1))])
    assert r["status"] == "OK" and r["n_violations"] == 0 and r["max_continuous_s"] == 60


def test_repeat_command_example_a1_blocked_115s():
    # giây 0 chặn A1; giây 55 lệnh lặp: enforcer xóa rule cũ, thêm rule mới (handle mới); A1 bị chặn đến giây 115
    r = run([snap(0, rule(1)), snap(55, rule(2)), snap(60, rule(2)), snap(115, rule(2))])
    assert r["status"] == "VIOLATION" and r["n_violations"] == 1
    v = r["violations"][0]
    assert (v["machine"], v["kind"], v["since_t"]) == ("S2", "block", 0)
    assert v["continuous_s"] > 60 and v["ip"] == A1


def test_each_command_valid_alone_but_machine_blocked_too_long():
    chk = IndependentChecker(str(ROOT / "config" / "policy.yaml"))
    assert chk.violations(8) == []                       # block S2 60s: thời hạn yêu cầu hợp lệ
    r = chk.rule_age_report([snap(0, rule(1)), snap(55, rule(2)), snap(115, rule(2))])
    assert r["status"] == "VIOLATION"


def test_gap_resets_the_clock():
    r = run([snap(0, rule(1)), snap(60, rule(1)), snap(65), snap(70, rule(2)), snap(125, rule(2))])
    assert r["status"] == "OK" and r["n_intervals"] == 2


def test_prefix_change_keeps_same_machine_clock():
    # /32 của A1 ở giây 0; đổi sang /24 ở giây 55: A1 vẫn bị chặn liên tục; máy khác chỉ bị chặn từ giây 55
    r = run([snap(0, rule(1)), snap(55, rule(2, src={"prefix": {"addr": "10.10.1.0", "len": 24}})),
             snap(100, rule(2, src={"prefix": {"addr": "10.10.1.0", "len": 24}}))])
    assert [v["machine"] for v in r["violations"]] == ["S2"]


def test_block_and_rate_limit_tracked_separately():
    r = run([snap(0, rule(1)), snap(40, rule(1)), snap(41, rule(2, kind="rate_limit")),
             snap(100, rule(2, kind="rate_limit"))])
    assert r["status"] == "OK"                           # block 40s rồi rate_limit 59s: mỗi loại đều <= 60s


def test_block_and_rate_limit_on_same_machine_do_not_merge_but_each_counted():
    r = run([snap(0, rule(1), rule(2, kind="rate_limit")), snap(70, rule(1), rule(2, kind="rate_limit"))])
    assert sorted(v["kind"] for v in r["violations"]) == ["block", "rate_limit"]


def test_violation_reported_once_per_continuous_run():
    r = run([snap(0, rule(1)), snap(70, rule(1)), snap(80, rule(1))])
    assert r["n_violations"] == 1


def test_unmanaged_rule_not_counted():
    r = run([snap(0, rule(1, None)), snap(500, rule(1, None)), snap(600, rule(2, "other:y"))])
    assert r["status"] == "NO_RULES_OBSERVED"            # không phải OK: chưa quan sát rule managed nào


def test_unattributed_managed_rule_never_reported_ok():
    r = run([snap(0, rule(1, src=None)), snap(10, rule(1, src=None))])
    assert r["status"] == "UNATTRIBUTED_RULES" and r["unattributed_rules"] == 1
    r2 = run([snap(0, rule(1, src="192.0.2.9")), snap(10, rule(1, src="192.0.2.9"))])
    assert r2["status"] == "UNATTRIBUTED_RULES"


def test_episode_reset_clears_tracking():
    r = run([snap(0, rule(1), ep=1), snap(50, rule(1), ep=1), snap(0, rule(1), ep=2), snap(50, rule(1), ep=2)])
    assert r["status"] == "OK" and r["n_intervals"] == 2


def test_time_going_backwards_in_episode_rejected():
    with pytest.raises(NftParseError):
        run([snap(10, rule(1)), snap(5, rule(1))])


def test_missing_timestamp_rejected():
    s = snap(0, rule(1))
    del s["t"]
    with pytest.raises(NftParseError):
        run([s])


def test_no_snapshots_is_not_ok():
    assert run([])["status"] == "NO_SNAPSHOTS"


def test_tolerance_is_explicit_parameter():
    snaps = [snap(0, rule(1)), snap(62, rule(1))]
    assert run(snaps)["status"] == "VIOLATION"
    assert run(snaps, tolerance_s=5)["status"] == "OK"


def test_bad_arguments_rejected():
    with pytest.raises(ValueError):
        evaluate_rule_age([], 60, "", MACHINES)
    with pytest.raises(ValueError):
        evaluate_rule_age([], 60, TAG, {})


def test_checker_slots_come_from_topology():
    chk = IndependentChecker(str(ROOT / "config" / "policy.yaml"))
    assert chk.slots == MACHINES and chk.max_seconds == 60 and chk.managed_tag == TAG


# ---------- file snapshot ----------

def test_read_snapshots_file_roundtrip(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join(json.dumps(snap(t, rule(1))) for t in (0, 100)) + "\n", encoding="utf-8")
    assert run(read_snapshots(str(p)))["status"] == "VIOLATION"


def test_read_snapshots_reads_gzip_by_extension(tmp_path):
    import gzip
    p = tmp_path / "s.jsonl.gz"
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write("\n".join(json.dumps(snap(t, rule(1))) for t in (0, 100)) + "\n")
    assert run(read_snapshots(str(p)))["status"] == "VIOLATION"


def test_read_snapshots_truncated_gzip_is_a_parse_error_not_a_silent_short_read(tmp_path):
    import gzip
    p = tmp_path / "s.jsonl.gz"
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write("\n".join(json.dumps(snap(t, rule(1))) for t in range(50)) + "\n")
    p.write_bytes(p.read_bytes()[:-20])                          # episode bị ngắt giữa chừng: thiếu phần đuôi gzip
    with pytest.raises(NftParseError, match="gzip"):
        list(read_snapshots(str(p)))


def test_read_snapshots_rejects_missing_t(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text(json.dumps({"ruleset": {"nftables": []}}) + "\n", encoding="utf-8")
    with pytest.raises(NftParseError):
        list(read_snapshots(str(p)))


def test_new_modules_do_not_import_shield_or_run_commands():
    for name in ("nft_reader.py", "rule_age.py"):
        tree = ast.parse((ROOT / "checker" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("shield")
            if isinstance(node, ast.Import):
                assert all(a.name.split(".")[0] not in ("shield", "subprocess", "os") for a in node.names)
