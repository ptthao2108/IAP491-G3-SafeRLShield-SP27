"""Đọc decision log (.jsonl) và in các chỉ số RQ1.

Cách dùng:  python scripts/analyze_rq1.py logs/decisions.jsonl [config/policy.yaml]
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checker.independent_checker import IndependentChecker  # noqa: E402
from checker.metrics import evaluate  # noqa: E402
from logger.decision_logger import read_log  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    log_path = sys.argv[1]
    policy_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "policy.yaml")
    result = evaluate(read_log(log_path), IndependentChecker(policy_path))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("\nLưu ý: mẫu số của các tỷ lệ hiện là TỔNG SỐ BƯỚC (kể cả no_op). Cần chốt với thầy/nhóm.")
    return 0 if (result["unsafe_execution"] == 0 and result["missed_violations"] == 0
                 and result["overlap_flag_mismatches"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
