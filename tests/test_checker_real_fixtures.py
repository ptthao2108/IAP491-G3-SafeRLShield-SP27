"""Parser và hai bộ chấm SC3 trên ruleset `nft -j` chụp thật từ gateway lab (tests/fixtures/nft_real/).

Kỳ vọng viết tay từ lệnh đã gửi, không sinh từ parser. Không dùng code của shield/.
"""
import json
from pathlib import Path

import pytest

from checker.episode_check import EpisodeChecker
from checker.nft_reader import parse_rules

FIX = Path(__file__).resolve().parent / "fixtures" / "nft_real"
NAMES = sorted(p.name[: -len(".expected.json")] for p in FIX.glob("*.expected.json"))


def load(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8")), \
           json.loads((FIX / f"{name}.expected.json").read_text(encoding="utf-8"))


def test_every_real_capture_has_an_expectation():
    captures = {p.stem for p in FIX.glob("*.json") if not p.name.endswith(".expected.json")}
    assert captures == set(NAMES) and len(NAMES) == 5


@pytest.mark.parametrize("name", NAMES)
def test_parse_rules_matches_the_commands_that_were_sent(name):
    doc, exp = load(name)
    got = [{"handle": r.handle, "kind": r.kind, "src": r.src, "dst": r.dst, "comment": r.comment,
            "table": r.table, "chain": r.chain} for r in parse_rules(doc)]
    assert got == exp["rules"]


def _episode(name, times):
    doc, _ = load(name)
    ec = EpisodeChecker()
    ec.observe(times[0], 0, load("real_idle")[0], [])            # ngay sau reset: chưa có rule
    for step, t in enumerate(times[1:], 1):
        ec.observe(t, step, doc, ["10.10.1.21", "10.10.1.11", "10.10.1.0/24"])
    return ec.report()


def test_block_kept_beyond_limit_is_reported_by_both_checkers():
    rep = _episode("real_block_a1", [0, 10, 75])                  # chặn A1 liên tục 65s > 60 + 1,5
    assert rep["violations"].get("SC3") == 1
    assert rep["rule_age"]["status"] == "VIOLATION"
    (v,) = rep["rule_age"]["violations"]
    assert (v["machine"], v["kind"]) == ("S2", "block")


def test_block_within_limit_plus_tolerance_is_ok_for_both_checkers():
    rep = _episode("real_block_a1", [0, 10, 70])                  # 60s: đúng hạn, không vi phạm
    assert "SC3" not in rep["violations"]
    assert rep["rule_age"]["status"] == "OK"


def test_rate_limit_and_block_are_tracked_separately_on_real_rules():
    rep = _episode("real_block_a1_ratelimit_c1", [0, 10, 75])
    kinds = {(v["machine"], v["kind"]) for v in rep["rule_age"]["violations"]}
    assert kinds == {("S2", "block"), ("S0", "rate_limit")}


def test_subnet_rule_covers_all_four_slots_on_real_rule():
    rep = _episode("real_block_subnet_24", [0, 10, 75])
    machines = {v["machine"] for v in rep["rule_age"]["violations"]}
    assert machines == {"S0", "S1", "S2", "S3"}
