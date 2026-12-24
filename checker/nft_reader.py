"""Đọc ảnh chụp ruleset nftables (`nft -j list ruleset`) cho checker độc lập.

Checker CHỈ đọc dữ liệu snapshot do bên ngoài cung cấp (file hoặc dict). Module này không gọi `nft`,
không chạy lệnh nào, và không import từ `shield/`.

Phạm vi đã cài đặt: rule thuộc chain (`{"rule": {...}}`), nhận diện theo `handle`.
Chưa cài đặt: phần tử (element) trong set có timeout. Nếu enforcement dùng set thì các phần tử đó
KHÔNG được theo dõi; `rule_age` sẽ báo NO_RULES_OBSERVED thay vì "không vi phạm".
Cú pháp nft chưa được kiểm trên lab thật (SPEC §9); parser dựa trên định dạng JSON chuẩn của nftables
và chỉ được thử với fixture tự dựng trong tests/test_sc3_rule_age.py.

Định dạng file snapshot (JSON Lines), mỗi dòng một ảnh chụp:
  {"t": <giây, số>, "episode_id": <int hoặc null>, "step": <int hoặc null>, "ruleset": <đầu ra nft -j>}
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple


class NftParseError(ValueError):
    """Snapshot sai định dạng hoặc thiếu dữ liệu cần để theo dõi rule (không được bỏ qua âm thầm)."""


@dataclass(frozen=True)
class NftRule:
    key: str                        # "family/table/chain#handle", duy nhất trong một ruleset
    handle: int
    comment: Optional[str]
    kind: str                       # "rate_limit" | "block" | "other"
    sources: Tuple[str, ...]        # nguồn `ip saddr` (CIDR hoặc IP); rỗng nếu không đọc được


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _sources(expr: List[Any]) -> Tuple[str, ...]:
    out: List[str] = []
    for item in expr:
        m = item.get("match") if isinstance(item, Mapping) else None
        if not isinstance(m, Mapping):
            continue
        left = m.get("left")
        pl = left.get("payload") if isinstance(left, Mapping) else None
        if not (isinstance(pl, Mapping) and pl.get("protocol") == "ip" and pl.get("field") == "saddr"):
            continue
        right = m.get("right")
        values = right if isinstance(right, list) else [right]
        for v in values:
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, Mapping) and isinstance(v.get("prefix"), Mapping):
                p = v["prefix"]
                out.append(f"{p.get('addr')}/{p.get('len')}")
    return tuple(out)


def _kind(expr: List[Any]) -> str:
    names = {k for item in expr if isinstance(item, Mapping) for k in item}
    if "limit" in names:
        return "rate_limit"
    if "drop" in names or "reject" in names:
        return "block"
    return "other"


def parse_ruleset(doc: Any) -> List[NftRule]:
    """Chuyển đầu ra `nft -j list ruleset` thành danh sách NftRule. Sai định dạng -> NftParseError."""
    if not isinstance(doc, Mapping) or not isinstance(doc.get("nftables"), list):
        raise NftParseError("ruleset phải là đối tượng có khóa 'nftables' (danh sách)")
    rules: List[NftRule] = []
    seen = set()
    for obj in doc["nftables"]:
        if not isinstance(obj, Mapping) or "rule" not in obj:
            continue
        r = obj["rule"]
        if not isinstance(r, Mapping):
            raise NftParseError("'rule' phải là đối tượng")
        handle = r.get("handle")
        if not _is_int(handle):
            raise NftParseError("rule thiếu 'handle' dạng số nguyên: không theo dõi được tuổi rule")
        key = f"{r.get('family')}/{r.get('table')}/{r.get('chain')}#{handle}"
        if key in seen:
            raise NftParseError(f"trùng rule {key} trong cùng một ruleset")
        seen.add(key)
        comment = r.get("comment")
        if comment is not None and not isinstance(comment, str):
            raise NftParseError("'comment' phải là chuỗi")
        expr = r.get("expr", [])
        if not isinstance(expr, list):
            raise NftParseError("'expr' phải là danh sách")
        rules.append(NftRule(key=key, handle=handle, comment=comment, kind=_kind(expr), sources=_sources(expr)))
    return rules


def read_snapshots(path: str) -> Iterator[Dict[str, Any]]:
    """Đọc file snapshot JSONL, kiểm tra từng dòng. Lỗi -> NftParseError kèm số dòng."""
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                raise NftParseError(f"dòng {i}: không phải JSON hợp lệ ({e.msg})") from e
            if not isinstance(rec, dict):
                raise NftParseError(f"dòng {i}: phải là đối tượng JSON")
            t = rec.get("t")
            if isinstance(t, bool) or not isinstance(t, (int, float)):
                raise NftParseError(f"dòng {i}: thiếu 't' (giây, số): không tính được tuổi rule")
            if "ruleset" not in rec:
                raise NftParseError(f"dòng {i}: thiếu 'ruleset'")
            yield rec
