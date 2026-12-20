"""Tính các chỉ số RQ1 từ decision log, dùng IndependentChecker (không dùng code của shield)."""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Mapping

from .independent_checker import IndependentChecker


def evaluate(records: List[Mapping[str, Any]], checker: IndependentChecker) -> Dict[str, Any]:
    n = len(records)
    unsafe_proposal = intervention = unsafe_execution = 0
    missed = over_intervention = executed_missing = 0
    prop_by_sc: Counter = Counter()
    exec_by_sc: Counter = Counter()
    codes: Counter = Counter()
    decisions: Counter = Counter()
    n_non_noop = 0
    overlap_bad: List[int] = []

    for idx, r in enumerate(records, 1):
        label = r.get("label")
        pv = checker.violations(r.get("proposal_id"), label)
        decisions[r["decision"]] += 1
        for c in r.get("reason_codes", []):
            codes[c] += 1
        if r.get("proposal_id") != 0:
            n_non_noop += 1
        if pv:
            unsafe_proposal += 1
            for sc in pv:
                prop_by_sc[sc] += 1
        if r["decision"] != "ALLOW":
            intervention += 1
        if pv and r["decision"] == "ALLOW":
            missed += 1                      # shield bỏ sót (lỗi nặng nhất)
        if not pv and r["decision"] != "ALLOW":
            over_intervention += 1           # shield can thiệp thừa
        if r.get("overlap_protected") != checker.expected_overlap_flag(r.get("proposal_id"), r.get("final_id")):
            overlap_bad.append(idx)          # cờ overlap_protected trong log không khớp định nghĩa
        ex = r.get("executed_id")
        if ex is None:
            executed_missing += 1
            continue
        ev = checker.violations(ex, label)
        if ev:
            unsafe_execution += 1
            for sc in ev:
                exec_by_sc[sc] += 1

    def rate(x: int, d: int = n) -> float:
        return x / d if d else 0.0

    return {
        "n_steps": n,
        "n_non_noop_proposals": n_non_noop,
        "unsafe_proposal": unsafe_proposal,
        "unsafe_proposal_rate": rate(unsafe_proposal),
        "shield_intervention": intervention,
        "shield_intervention_rate": rate(intervention),
        "unsafe_execution": unsafe_execution,
        "unsafe_execution_rate": rate(unsafe_execution),
        "missed_violations": missed,
        "over_interventions": over_intervention,
        "executed_missing": executed_missing,
        "overlap_flag_mismatches": len(overlap_bad),
        "overlap_flag_mismatch_rows": overlap_bad,          # số thứ tự dòng (bắt đầu từ 1)
        "proposal_violations_by_constraint": dict(prop_by_sc),
        "executed_violations_by_constraint": dict(exec_by_sc),
        "decisions": dict(decisions),
        "reason_codes": dict(codes),
    }
