"""Thời điểm gateway áp và hết hạn từng rule (`registry_meta` của snapshot), dùng cho SC3.

Snapshot cách nhau cả chục giây nên hai snapshot liên tiếp cùng thấy một máy bị phủ không chứng minh được máy đó bị chặn
liên tục: rule cũ có thể đã hết hạn và rule mới được áp sau một khoảng trống. Khi `registry_meta` có đủ `applied_at`
(rule mới) và `expires_at` (rule cũ), khoảng trống lớn hơn dung sai thì đồng hồ SC3 bắt đầu lại từ lúc rule mới được áp.
Thiếu hoặc sai định dạng thì KHÔNG đặt lại đồng hồ (giữ cách tính cũ, nghiêng về báo vi phạm).
Giờ trong `registry_meta` là giờ gateway, giờ snapshot là giờ máy chụp: chỉ so số gateway với nhau, trừ nhãn suy từ snapshot
(`label_from_nft`) so `expires_at` với giờ snapshot, giả định hai đồng hồ lệch nhau không đáng kể (run `rc302_meta_check`:
snapshot.t - applied_at nằm trong 0,10-0,52s ở 53 lần, nhất quán với độ trễ một bước; chưa tách được độ lệch đồng hồ).
"""
from __future__ import annotations

import ipaddress
from typing import Any, Mapping, Optional, Tuple

# Bộ dọn rule hết hạn của enforcer lab chạy mỗi 1s: rule có thể còn tới 1s sau `expires_at`, nên khoảng trống thật
# nằm trong [applied_at - expires_at - REAPER_LAG_S, applied_at - expires_at].
REAPER_LAG_S = 1.0


def meta_key(src: Optional[str]) -> Optional[str]:
    """Nguồn của rule ("10.10.1.21/32", "10.10.1.0/24") -> khóa registry của enforcer ("10.10.1.21", "10.10.1.0/24")."""
    if not src:
        return None
    try:
        net = ipaddress.ip_network(str(src), strict=False)
    except ValueError:
        return None
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def _number(value: Any) -> Optional[float]:
    return None if isinstance(value, bool) or not isinstance(value, (int, float)) else float(value)


def rule_times(meta: Any, src: Optional[str]) -> Optional[Tuple[float, float]]:
    """(applied_at, expires_at) của rule có nguồn `src`, hoặc None nếu không có số dùng được."""
    if not isinstance(meta, Mapping):
        return None
    entry = meta.get(meta_key(src))
    if not isinstance(entry, Mapping):
        return None
    applied, expires = _number(entry.get("applied_at")), _number(entry.get("expires_at"))
    return None if applied is None or expires is None else (applied, expires)


def starts_new_restriction(prev_applied: Optional[float], prev_expires: Optional[float], applied: Optional[float],
                           tolerance_s: float) -> bool:
    """Mọi rule đang phủ máy đều mới hơn rule phủ nó ở snapshot trước (`applied` = áp sớm nhất trong các rule đang phủ,
    `prev_applied`/`prev_expires` = áp muộn nhất và hết hạn muộn nhất lúc trước) và cách rule cũ hết hạn quá dung sai:
    máy được thả ra giữa hai rule. Chỉ so số của gateway với nhau, không dùng giờ snapshot (đồng hồ khác máy).
    Rule rộng hơn còn sống (áp sớm hơn) thì không phải rule mới."""
    if prev_applied is None or prev_expires is None or applied is None or applied <= prev_applied:
        return False
    return applied - prev_expires - REAPER_LAG_S > tolerance_s
