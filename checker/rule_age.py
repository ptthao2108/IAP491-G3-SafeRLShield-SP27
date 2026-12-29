"""SC3 theo THỜI GIAN MÁY BỊ CHẶN LIÊN TỤC (SPEC §9.1), theo máy và loại hành động.

SC3 bảo vệ MÁY, không bảo vệ rule: không máy nào bị chặn quá 60s. Lệnh nào xét riêng cũng hợp lệ nhưng lặp lại
thì máy bị chặn mãi (chặn A1 giây 0, lặp giây 55: A1 bị chặn 115s). Vì vậy đồng hồ gắn vào (máy, loại), không gắn
vào rule hay handle:
- rule bị xóa rồi thêm lại (handle mới), hoặc đổi /32 sang /24 mà vẫn phủ máy đó: máy vẫn bị chặn liên tục;
- block và rate_limit tính riêng;
- rule /24 phủ mọi máy có IP nằm trong dải (mỗi máy có đồng hồ riêng).

Quy ước và giới hạn (ghi rõ để không đọc quá mức):
- Đồng hồ chạy từ snapshot đầu tiên máy được phủ, và reset ở snapshot đầu tiên máy KHÔNG được phủ. Hai snapshot liên tiếp
  cùng thấy máy bị phủ thì coi là liên tục (một khoảng hở ngắn hơn chu kỳ chụp sẽ không thấy được). Thời lượng là CẬN DƯỚI.
- Chỉ xét rule managed (SPEC §9) có loại block hoặc rate_limit: comment bắt đầu bằng `managed_rule_tag` VÀ nguồn có trong
  `registry` của snapshot. Snapshot không có khóa `registry` hoặc registry là null (không đọc được) thì không loại được rule
  nào: rule có tag vẫn được tính. Rule đã xác minh managed (hoặc đã được tính) một lần thì vẫn tính dù registry bỏ nó sớm hơn nft.
- Máy lấy từ nguồn `ip saddr` của rule đối chiếu với IP slot trong topology. Rule managed không quy được về máy nào
  được đếm trong `unattributed_rules`; khi đó trạng thái không bao giờ là OK.
- Mỗi episode có bộ theo dõi riêng; thời gian trong một episode phải không giảm.
- Snapshot có `registry_meta` (`applied_at`, `expires_at` từng rule; checker/registry_meta.py): rule mới cách rule cũ hết hạn
  quá `tolerance_s` (đã trừ chu kỳ dọn 1s của enforcer) thì đồng hồ bắt đầu lại từ snapshot đầu tiên thấy rule mới; thiếu hoặc sai thì giữ quy ước trên.
- `tolerance_s` của hàm này mặc định 0 (không dung sai); `IndependentChecker.rule_age_report` truyền 1,5s lấy từ `policy.yaml` (SPEC §9.1).
- Không có snapshot: NO_SNAPSHOTS. Không thấy rule managed nào: NO_RULES_OBSERVED. Cả hai đều KHÔNG phải OK.
Checker chỉ PHÁT HIỆN; muốn NGĂN thì shield từ chối lệnh lặp (RC-302). Không import từ `shield/`; không gọi nft.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from .nft_reader import NftParseError, Rule, parse_rules, registry_networks
from .registry_meta import rule_times, starts_new_restriction


def _networks(rule: Rule) -> Optional[List[Any]]:
    out = []
    for s in rule.sources:
        try:
            out.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            return None
    return out or None


def _registry_networks(registry: Any) -> Optional[List[Any]]:
    """None nếu snapshot không có registry dùng được (thiếu khóa, null hoặc có mục không phải IP/CIDR)."""
    return registry_networks(registry)


def evaluate_rule_age(
    snapshots: Iterable[Mapping[str, Any]],
    max_seconds: float,
    managed_tag: str,
    machines: Mapping[str, str],
    tolerance_s: float = 0.0,
) -> Dict[str, Any]:
    if not isinstance(managed_tag, str) or not managed_tag:
        raise ValueError("managed_tag rỗng: không phân biệt được rule managed")
    if max_seconds <= 0 or tolerance_s < 0:
        raise ValueError("max_seconds phải > 0 và tolerance_s >= 0")
    if not machines:
        raise ValueError("machines rỗng: không quy được rule về máy nào")
    ips = {name: ipaddress.ip_address(str(ip)) for name, ip in machines.items()}

    limit = float(max_seconds) + float(tolerance_s)
    since: Dict[Tuple[Any, str, str], float] = {}      # (episode, máy, loại) -> t bắt đầu chặn liên tục
    flagged = set()
    prev_cover: Dict[Tuple[Any, str, str], Tuple[float, float]] = {}   # (ep, máy, loại) -> (áp muộn nhất, hết hạn muộn nhất) của rule phủ ở snapshot trước
    last_t: Dict[Any, float] = {}
    counted_before: Dict[Any, set] = {}                 # episode -> rule (key, nội dung) đã được tính ở snapshot trước
    violations: List[Dict[str, Any]] = []
    unattributed = set()
    n_snap = n_intervals = n_managed_seen = 0
    max_cont = 0.0

    for rec in snapshots:
        n_snap += 1
        t = rec.get("t")
        if isinstance(t, bool) or not isinstance(t, (int, float)):
            raise NftParseError(f"snapshot {n_snap}: thiếu 't' dạng số")
        t = float(t)
        ep = rec.get("episode_id")
        if ep in last_t and t < last_t[ep]:
            raise NftParseError(f"snapshot {n_snap}: thời gian giảm trong episode {ep}")
        last_t[ep] = t
        meta = rec.get("registry_meta")

        covering: Dict[Tuple[str, str], List[str]] = {}
        times: Dict[Tuple[str, str], List[Tuple[float, float]]] = {}   # (applied_at, expires_at) của các rule phủ
        known = _registry_networks(rec.get("registry"))
        counted_now = set()
        for r in parse_rules(rec.get("ruleset")):
            if not (r.comment or "").startswith(managed_tag) or r.kind not in ("block", "rate_limit"):
                continue
            ident = (r.key, r.src, r.dst, r.kind, r.comment)
            target = r.src or r.dst
            verified = known is not None and target is not None and ipaddress.ip_network(target) in known
            if not (known is None or verified or ident in counted_before.get(ep, ())):
                continue                               # có tag nhưng không phải của hệ thống: không tính
            counted_now.add(ident)
            n_managed_seen += 1
            nets = _networks(r)
            hit = [n for n, ip in ips.items() if nets and any(ip in net for net in nets)]
            if not hit:
                unattributed.add(r.key)
                continue
            for name in hit:
                covering.setdefault((name, r.kind), []).append(r.key)
                got = rule_times(meta, r.src)
                if got:
                    times.setdefault((name, r.kind), []).append(got)

        counted_before[ep] = counted_now
        for k in [k for k in since if k[0] == ep and (k[1], k[2]) not in covering]:
            del since[k]                               # máy hết bị phủ: reset đồng hồ
            flagged.discard(k)
            prev_cover.pop(k, None)
        for (name, kind), keys in covering.items():
            k = (ep, name, kind)
            got = times.get((name, kind), ())
            applied = min((a for a, _ in got), default=None)
            prev = prev_cover.get(k, (None, None))
            if k in since and starts_new_restriction(prev[0], prev[1], applied, tolerance_s):
                since[k] = t                            # máy từng được thả ra giữa hai rule: đồng hồ bắt đầu từ snapshot này
                flagged.discard(k)
                n_intervals += 1
            if k not in since:
                since[k] = t
                n_intervals += 1
            if got and len(got) == len(keys):               # mọi rule phủ đều có số: lưu để so ở snapshot sau
                prev_cover[k] = (max(a for a, _ in got), max(e for _, e in got))
            else:
                prev_cover.pop(k, None)
            cont = t - since[k]
            max_cont = max(max_cont, cont)
            if cont > limit and k not in flagged:
                flagged.add(k)
                violations.append({
                    "episode_id": ep, "machine": name, "ip": str(ips[name]), "kind": kind,
                    "since_t": since[k], "detected_t": t, "continuous_s": cont, "rules": sorted(keys),
                })

    if n_snap == 0:
        status = "NO_SNAPSHOTS"
    elif violations:
        status = "VIOLATION"
    elif unattributed:
        status = "UNATTRIBUTED_RULES"
    elif n_intervals == 0:
        status = "NO_RULES_OBSERVED"
    else:
        status = "OK"
    return {
        "status": status,
        "n_snapshots": n_snap,
        "n_intervals": n_intervals,
        "n_violations": len(violations),
        "unattributed_rules": len(unattributed),
        "max_continuous_s": max_cont,
        "max_seconds": float(max_seconds),
        "tolerance_s": float(tolerance_s),
        "duration_is_lower_bound": True,
        "violations": violations,
    }
