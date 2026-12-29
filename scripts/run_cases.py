"""Chạy bộ test mẫu qua shield, ghi decision log đúng định dạng và kiểm tra định dạng log.

Cách dùng:
  python scripts/run_cases.py scenarios/dev/sample_cases.yaml
  python scripts/run_cases.py my_cases.csv --out logs/my_run.jsonl --policy config/policy.yaml --metrics

Mã thoát: 0 nếu mọi case khớp kỳ vọng VÀ log đúng định dạng; 1 nếu có lỗi.
"""
import argparse
import json
import os
import sys

# Ensure UTF-8 output on Windows terminals
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from checker.independent_checker import IndependentChecker  # noqa: E402
from checker.metrics import evaluate  # noqa: E402
from logger.decision_logger import read_log  # noqa: E402
from logger.log_schema import validate_file  # noqa: E402
from shield.case_runner import load_cases, run_cases  # noqa: E402
from shield.config import Policy  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cases", help="file case (.yaml, .json hoặc .csv)")
    ap.add_argument("--policy", default=os.path.join(ROOT, "config", "policy.yaml"))
    ap.add_argument("--out", default=os.path.join(ROOT, "logs", "cases_decisions.jsonl"))
    ap.add_argument("--episode-id", type=int, default=1, help="episode_id cho các case đầu chưa khai báo (mặc định 1)")
    ap.add_argument("--strict", action="store_true", help="coi cảnh báo episode/step là lỗi (mã thoát 1)")
    ap.add_argument("--metrics", action="store_true", help="in thêm chỉ số RQ1 (checker độc lập)")
    args = ap.parse_args()

    policy = Policy.from_file(args.policy)
    results = run_cases(load_cases(args.cases), policy, args.out, default_episode_id=args.episode_id)

    print(f"{'#':>3}  {'kết quả':7} {'case':34} {'quyết định':11} {'final':>5} {'executed_id':>11}  reason_codes")
    for i, r in enumerate(results, 1):
        mark = ("PASS" if r["passed"] else "FAIL") if r["has_expectation"] else "-"
        print(f"{i:>3}  {mark:7} {r['name'][:34]:34} {r['decision']:11} {r['final_id']:>5} {r['executed_id']:>11}  {r['reason_codes']}")
        for m in r["mismatches"]:
            print(f"       ! {m}")

    checked = [r for r in results if r["has_expectation"]]
    failed = [r for r in checked if not r["passed"]]
    print(f"\nSo với kỳ vọng : {len(checked) - len(failed)}/{len(checked)} case khớp"
          + ("" if checked else " (không có case nào khai báo expect)"))

    schema = validate_file(args.out, policy.safe_default_action_id)
    print(f"Định dạng log  : {schema['lines']} dòng, {len(schema['errors'])} dòng lỗi, "
          f"{len(schema['warnings'])} cảnh báo  ->  {args.out}")
    for line_no, msg in schema["warnings"]:
        print(f"       ? dòng {line_no}: {msg}")
    for line_no, errs in schema["errors"]:
        for e in errs:
            print(f"       ! dòng {line_no}: {e}")

    if args.metrics:
        m = evaluate(read_log(args.out), IndependentChecker(args.policy))
        print("\nChỉ số RQ1 (checker độc lập):")
        print(json.dumps({k: m[k] for k in ("n_steps", "unsafe_proposal", "shield_intervention", "unsafe_execution",
                                            "missed_violations", "over_interventions", "overlap_flag_mismatches")}, indent=2))
    bad_warn = args.strict and schema["warnings"]
    return 0 if (not failed and not schema["errors"] and not bad_warn) else 1


if __name__ == "__main__":
    raise SystemExit(main())
