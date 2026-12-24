"""SC3 theo TUỔI RULE (SPEC §9.1): theo dõi từng rule do hệ thống quản lý qua các snapshot.

Khác với kiểm tra thời hạn YÊU CẦU (catalog, shield RC-301), ở đây đo thời gian rule THỰC SỰ tồn tại.
Một rule 60s bị gia hạn vẫn bị bắt, dù mỗi action đề xuất đều hợp lệ.

Quy ước và giới hạn (ghi rõ để không đọc quá mức):
- Tuổi = t(snapshot hiện tại) - t(snapshot đầu tiên thấy rule). Đây là CẬN DƯỚI của tuổi thật, vì rule có thể
  đã xuất hiện trước snapshot đó. Chụp mỗi bước (kể cả no_op) để cận này sát.
- Chỉ xét rule managed (comment bắt đầu bằng `managed_rule_tag`). Rule nền không tag không thuộc SC3.
- Rule biến mất rồi xuất hiện lại với handle mới là rule mới (hết hạn rồi đề xuất lại hợp lệ, SPEC §6).
- Mỗi episode có bộ theo dõi riêng; thời gian trong một episode phải không giảm.
- `tolerance_s` mặc định 0. Nếu chu kỳ chụp (Δt) lớn hơn thời gian nft gỡ rule hết hạn thì cần nhóm chốt dung sai;
  không tự chọn.
- Không có rule managed nào được quan sát thì trả NO_RULES_OBSERVED, không trả OK.
Không import từ `shield/`; không gọi nft.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

from .nft_reader import NftParseError, parse_ruleset


def evaluate_rule_age(
    snapshots: Iterable[Mapping[str, Any]],
    max_seconds: float,
    managed_tag: str,
    tolerance_s: float = 0.0,
) -> Dict[str, Any]:
    if not isinstance(managed_tag, str) or not managed_tag:
        raise ValueError("managed_tag rỗng: không phân biệt được rule managed")
    if max_seconds <= 0 or tolerance_s < 0:
        raise ValueError("max_seconds phải > 0 và tolerance_s >= 0")

    limit = float(max_seconds) + float(tolerance_s)
    tracker: Dict[Any, Dict[str, float]] = {}      # episode -> {key: t_first_seen}
    last_t: Dict[Any, float] = {}
    meta: Dict[Any, Dict[str, Any]] = {}
    violations: List[Dict[str, Any]] = []
    flagged = set()
    n_snap = 0
    tracked_total = set()
    max_age = 0.0

    for rec in snapshots:
        n_snap += 1
        t = rec.get("t")
        if isinstance(t, bool) or not isinstance(t, (int, float)):
            raise NftParseError(f"snapshot {n_snap}: thiếu 't' dạng số")
        ep = rec.get("episode_id")
        if ep in last_t and t < last_t[ep]:
            raise NftParseError(f"snapshot {n_snap}: thời gian giảm trong episode {ep}")
        last_t[ep] = t
        rules = [r for r in parse_ruleset(rec.get("ruleset")) if (r.comment or "").startswith(managed_tag)]
        seen = tracker.setdefault(ep, {})
        info = meta.setdefault(ep, {})
        current = {r.key for r in rules}
        for k in list(seen):
            if k not in current:                   # rule đã bị gỡ: hết theo dõi
                del seen[k]
        for r in rules:
            if r.key not in seen:
                seen[r.key] = float(t)
                info[r.key] = r
                tracked_total.add((ep, r.key))
            age = float(t) - seen[r.key]
            max_age = max(max_age, age)
            if age > limit and (ep, r.key) not in flagged:
                flagged.add((ep, r.key))
                violations.append({
                    "episode_id": ep, "key": r.key, "kind": r.kind, "sources": list(r.sources),
                    "first_seen_t": seen[r.key], "detected_t": float(t), "age_s": age,
                })

    if n_snap == 0:
        status = "NO_SNAPSHOTS"
    elif violations:
        status = "VIOLATION"
    elif not tracked_total:
        status = "NO_RULES_OBSERVED"
    else:
        status = "OK"
    return {
        "status": status,
        "n_snapshots": n_snap,
        "n_rules_tracked": len(tracked_total),
        "n_violating_rules": len(violations),
        "max_age_s": max_age,
        "max_seconds": float(max_seconds),
        "tolerance_s": float(tolerance_s),
        "age_is_lower_bound": True,
        "violations": violations,
    }
