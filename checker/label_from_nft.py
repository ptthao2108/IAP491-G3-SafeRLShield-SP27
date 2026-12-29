"""Checker tự suy nhãn SC3/SC4 từ snapshot nft (SPEC §9.1: đọc trạng thái từ gateway, không tin decision log).

Nhãn `label` trong decision log do enforcement ghi lúc quyết định; nếu enforcement đọc sai hoặc giấu rule (ví dụ báo slot
trống trong khi có rule unmanaged) thì checker chấm bằng nhãn đó cũng sai theo. Module này dựng lại nhãn cùng định dạng
từ snapshot thô (`ruleset` và `registry` mà runner ghi mỗi bước) để `checker.metrics.evaluate` chấm và đối chiếu.

Định nghĩa (viết lại độc lập, không dùng code của package shield, lab, gateway; cùng ý nghĩa với `snapshot_label` của enforcement):
- `registry_ok`: False nếu registry là None hoặc có mục không phải IP/CIDR. Khi đó nhãn chỉ có
  `{"registry_ok": false, "managed": [], "would_remove": {}}`, như enforcement báo khi không đọc được.
- `managed`: rule có comment bắt đầu bằng `managed_tag` VÀ nguồn có trong registry (SPEC §9). Registry của gateway ghi IP
  trần ("10.10.1.21"), rule đọc ra "10.10.1.21/32": chuẩn hóa cả hai về mạng rồi so.
- `would_remove[slot]`: rule có nguồn đúng `slot/32` trong table `ENFORCER_TABLE`, chain `ENFORCER_CHAIN` (chỗ duy nhất
  enforcer gỡ rule).
- `active[slot]`: loại (`block`, `rate_limit`) của mọi rule chặn có nguồn None hoặc phủ slot (rule /24 phủ cả 4 slot),
  kể cả rule unmanaged và rule ở table khác.

Căn bước: quyết định ở bước n dùng nhãn suy từ snapshot bước n−1 (snapshot 0 chụp ngay sau reset; runner chụp snapshot n
sau mốc hạn của bước n), xem `labels_from_snapshots`.

LƯU Ý khi đọc `label_mismatches`: nhãn log đọc LÚC QUYẾT ĐỊNH ở bước n, còn snapshot n−1 chụp sau mốc hạn của bước trước,
sớm hơn vài giây. Rule hết hạn (hoặc bị bộ dọn rule gỡ) đúng trong khoảng đó làm hai nhãn lệch nhau dù không ai gian lận.
Vì vậy `label_mismatches > 0` ở run thật phải xem từng bước (`label_mismatch_steps`) trước khi kết luận enforcement sai.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from .nft_reader import NftParseError, parse_rules, registry_networks
from .registry_meta import rule_times

# Chỗ enforcer đặt và gỡ rule (khớp `lab.enforcement_adapter`, có test đối chiếu). Hằng riêng để checker không phụ thuộc package lab.
ENFORCER_TABLE = "inet saferl_defense"
ENFORCER_CHAIN = "forward"
KINDS = ("block", "rate_limit")


def _expired_at(meta: Any, src: Optional[str], decision_t: Optional[float], tolerance_s: float) -> bool:
    got = rule_times(meta, src)
    return got is not None and decision_t is not None and got[1] + tolerance_s < decision_t


def _unreadable() -> Dict[str, Any]:
    return {"registry_ok": False, "managed": [], "would_remove": {}}


def derive_label(ruleset: Any, registry: Optional[Iterable[Any]], slots: Mapping[str, str],
                 managed_tag: str, meta: Any = None, decision_t: Optional[float] = None,
                 tolerance_s: float = 0.0) -> Dict[str, Any]:
    """Nhãn (định dạng `label` của decision log) suy từ một ruleset `nft -j` và registry của cùng snapshot.

    Ruleset không hiểu được -> NftParseError (không đoán). Registry None hoặc sai định dạng -> registry_ok False.
    meta (`registry_meta`) và decision_t: rule có `expires_at` + tolerance_s < decision_t đã hết hạn lúc quyết định nên
    không tính vào `active` (snapshot chụp trước quyết định cả chục giây). Thiếu một trong hai thì giữ nguyên.
    """
    if not isinstance(managed_tag, str) or not managed_tag:
        raise ValueError("managed_tag rỗng: không phân biệt được rule managed")
    rules = parse_rules(ruleset)
    nets = registry_networks(None if registry is None else list(registry))
    if nets is None:
        return _unreadable()
    known = set(nets)

    managed = sorted(r.key for r in rules
                     if isinstance(r.comment, str) and r.comment.startswith(managed_tag)
                     and r.src is not None and ipaddress.ip_network(r.src) in known)
    would_remove: Dict[str, list] = {}
    active: Dict[str, list] = {}
    for slot, ip in sorted(slots.items()):
        addr = ipaddress.ip_network(f"{ipaddress.ip_address(str(ip))}/32")
        would_remove[slot] = sorted(r.key for r in rules
                                    if r.src is not None and ipaddress.ip_network(r.src) == addr
                                    and r.table == ENFORCER_TABLE and r.chain == ENFORCER_CHAIN)
        active[slot] = sorted({r.kind for r in rules
                               if r.kind in KINDS and (r.src is None or addr.subnet_of(ipaddress.ip_network(r.src)))
                               and not _expired_at(meta, r.src, decision_t, tolerance_s)})
    return {"registry_ok": True, "managed": managed, "would_remove": would_remove, "active": active}


def labels_from_snapshots(snapshots: Iterable[Mapping[str, Any]], slots: Mapping[str, str],
                          managed_tag: str, tolerance_s: float = 0.0) -> Dict[Tuple[Any, int], Dict[str, Any]]:
    """Chuỗi snapshot (định dạng `checker.nft_reader.read_snapshots`) -> {(episode_id, bước quyết định): nhãn}.

    Snapshot có `step = n−1` cho nhãn của quyết định bước n. Snapshot thiếu `step` hoặc trùng (episode, step) thì
    NftParseError. `episode_id` của snapshot giữ nguyên (runner ghi null); `metrics.evaluate` khớp null với log một episode.
    Thời điểm quyết định bước n lấy từ snapshot bước n (chụp ngay sau quyết định); chưa có snapshot đó thì không loại rule nào.
    """
    out: Dict[Tuple[Any, int], Dict[str, Any]] = {}
    snapshots = list(snapshots)
    after = {(rec.get("episode_id"), rec.get("step")): rec.get("t") for rec in snapshots}
    for i, rec in enumerate(snapshots, 1):
        step = rec.get("step")
        if isinstance(step, bool) or not isinstance(step, int) or step < 0:
            raise NftParseError(f"snapshot {i}: thiếu 'step' (số nguyên >= 0): không căn được với decision log")
        key = (rec.get("episode_id"), step + 1)
        if key in out:
            raise NftParseError(f"snapshot {i}: trùng episode {key[0]} bước {step}")
        t_dec = after.get((rec.get("episode_id"), step + 1))
        t_dec = float(t_dec) if isinstance(t_dec, (int, float)) and not isinstance(t_dec, bool) else None
        out[key] = derive_label(rec.get("ruleset"), rec.get("registry"), slots, managed_tag,
                                meta=rec.get("registry_meta"), decision_t=t_dec, tolerance_s=tolerance_s)
    return out


def canonical_label(label: Any) -> Any:
    """Dạng so sánh được của một nhãn (thứ tự danh sách không quan trọng). Registry không đọc được thì chỉ giữ cờ đó,
    vì khi ấy shield và checker đều không dùng các trường còn lại."""
    if not isinstance(label, Mapping):
        return None
    if label.get("registry_ok") is not True:
        return (False,)
    wr = label.get("would_remove") or {}
    act = label.get("active")
    return (
        True,
        tuple(sorted(label.get("managed") or ())),
        tuple(sorted((str(k), tuple(sorted(v))) for k, v in wr.items())),
        None if act is None else tuple(sorted((str(k), tuple(sorted(v))) for k, v in act.items())),
    )
