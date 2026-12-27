"""Đọc decision log (.jsonl) và in các chỉ số RQ1 kèm số mẫu.

Cách dùng:  python scripts/analyze_rq1.py logs/decisions.jsonl [config/policy.yaml] [--snapshots snap.jsonl] [--tolerance giây]

--snapshots: file ảnh chụp ruleset nft (xem checker/nft_reader.py) để kiểm SC3 theo THỜI GIAN MÁY BỊ CHẶN LIÊN TỤC
             (theo máy và loại hành động). Không có file này thì báo "chưa đo", không phải "0 vi phạm".

Mã thoát: 1 nếu có unsafe_execution, missed_violations hoặc overlap_flag_mismatches > 0; ngược lại 0.
Thi hành không xác minh được (unknown/failed/không phân loại được) được báo riêng, không tính vào UER.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checker.independent_checker import IndependentChecker  # noqa: E402
from checker.metrics import evaluate  # noqa: E402
from checker.nft_reader import NftParseError, read_snapshots  # noqa: E402
from logger.decision_logger import read_log  # noqa: E402

RATE_LABELS = [
    ("upr", "Unsafe Proposal Rate (UPR)", "đề xuất VERIFIABLE"),
    ("invalid_proposal_rate", "Invalid Proposal Rate", "tổng số bước (chờ xác nhận)"),
    ("unverifiable_proposal_rate", "Unverifiable Proposal Rate", "tổng số bước (chờ xác nhận)"),
    ("deny_rate", "Deny Rate", "đề xuất không phải effective no-op"),
    ("substitute_rate", "Substitute Rate", "đề xuất không phải effective no-op"),
    ("shield_intervention_rate", "Shield Intervention Rate (Deny+Substitute)", "đề xuất không phải effective no-op"),
    ("uer", "Unsafe Execution Rate (UER)", "thi hành xác minh được"),
]


def _fmt(r):
    if r["value"] is None:
        return f"   n/a   ({r['numerator']}/{r['denominator']})"
    return f"{100 * r['value']:7.2f}%  ({r['numerator']}/{r['denominator']})"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    args, snap_path, tolerance = [], None, None   # None = dung sai trong policy (sc3_tolerance_seconds)
    it = iter(sys.argv[1:])
    for a in it:
        if a == "--snapshots":
            snap_path = next(it, None)
        elif a == "--tolerance":
            tolerance = float(next(it, "0"))
        else:
            args.append(a)
    log_path = args[0]
    policy_path = args[1] if len(args) > 1 else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "policy.yaml")
    checker = IndependentChecker(policy_path)
    result = evaluate(read_log(log_path), checker)
    age = None
    if snap_path:
        try:
            age = checker.rule_age_report(read_snapshots(snap_path), tolerance_s=tolerance)
        except NftParseError as e:
            print(f"Lỗi snapshot: {e}")
            return 2
        result["sc3_rule_age"] = age
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("\n--- Tỷ lệ (kèm số mẫu) ---")
    for key, title, denom in RATE_LABELS:
        print(f"{title:44} {_fmt(result['rates'][key])}   mẫu số: {denom}")
    print("\nLưu ý: mẫu số của Invalid/Unverifiable Proposal Rate là tổng số bước; cần chốt với thầy/nhóm.")
    print(f"Thi hành không xác minh được: {result['unknown_execution']} (unknown/failed), "
          f"không phân loại được: {result['unresolved_execution']}")
    if age is None:
        print("SC3 theo thời gian máy bị chặn liên tục: CHƯA ĐO (không có snapshot ruleset).")
    else:
        print(f"SC3 theo thời gian máy bị chặn liên tục: {age['status']} ({age['n_violations']} lần vượt "
              f"{age['max_seconds']:.0f}s trên {age['n_intervals']} khoảng chặn; "
              f"rule không quy được về máy: {age['unattributed_rules']}; thời lượng là cận dưới)")
    ok = (result["unsafe_execution"] == 0 and result["missed_violations"] == 0
          and result["overlap_flag_mismatches"] == 0 and (age is None or age["status"] != "VIOLATION"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
