"""Đọc ảnh chụp ruleset nftables (`nft -j list ruleset`) cho checker độc lập (SPEC §9.1).

Module chỉ đọc dữ liệu có sẵn (dict hoặc file JSONL). Không gọi nft, không chạy lệnh nào, không dùng code của
shield/, lab/, gateway/. Chụp ruleset từ gateway nằm ở `lab/nft_snapshot.py`.
Gặp điều không hiểu được thì báo lỗi, không đoán: bỏ qua một rule là chấm sót (fail-open).

Định dạng file snapshot (JSON Lines), mỗi dòng một ảnh chụp:
  {"t": <giây, số>, "episode_id": <int hoặc null>, "step": <int hoặc null>, "ruleset": <đầu ra nft -j>}
Chưa cài đặt: phần tử (element) trong set có timeout. Chưa kiểm với nft thật ngoài fixture.
"""

import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Dict, Iterator, Optional, Tuple


class NftParseError(ValueError):
    """Ruleset hoặc snapshot sai định dạng, hoặc có rule không hiểu được."""


# verdict không chặn gói: rule chỉ đếm hoặc ghi log
_HARMLESS = {"counter", "log", "accept"}


@dataclass(frozen=True)
class Rule:
    """Một rule drop đang có trên đường forward."""

    handle: int
    src: Optional[str]      # "10.10.1.21/32"; None = mọi nguồn
    dst: Optional[str]      # "10.10.2.10/32"; None = mọi đích
    kind: str               # "block" hoặc "rate_limit"
    comment: Optional[str]
    table: str = ""         # "inet saferl_defense"; handle chỉ duy nhất trong một table
    chain: str = ""

    @property
    def key(self) -> str:
        return f"{self.table}/{self.chain}#{self.handle}"

    @property
    def sources(self) -> Tuple[str, ...]:
        return (self.src,) if self.src else ()


def _address(value):
    if isinstance(value, dict) and set(value) == {"prefix"}:
        value = f"{value['prefix']['addr']}/{value['prefix']['len']}"
    if not isinstance(value, str) or value.startswith("@"):
        raise NftParseError(f"không hiểu địa chỉ: {value!r}")
    return str(ipaddress.ip_network(value, strict=False))


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _parse_rule(raw):
    """Rule drop -> Rule; rule không chặn gói -> None."""
    if not _is_int(raw.get("handle")):
        raise NftParseError("rule thiếu 'handle' dạng số nguyên: không theo dõi được rule")
    expr = raw["expr"]
    keys = [next(iter(e)) for e in expr]
    if "drop" not in keys and "reject" not in keys:
        unknown = [k for k in keys if k not in _HARMLESS | {"match", "limit"}]
        if unknown:
            raise NftParseError(f"rule {raw['handle']}: không hiểu {unknown}")
        return None

    address, kind = {"saddr": None, "daddr": None}, "block"
    for item, key in zip(expr, keys):
        if key == "match":
            match = item["match"]
            payload = match["left"].get("payload", {})
            field = payload.get("field")
            if match["op"] != "==" or payload.get("protocol") != "ip" or field not in address:
                raise NftParseError(f"rule {raw['handle']}: điều kiện chưa hỗ trợ {match}")
            address[field] = _address(match["right"])
        elif key == "limit":
            if not item["limit"].get("inv"):  # chỉ hiểu "limit rate over ... drop"
                raise NftParseError(f"rule {raw['handle']}: limit không phải dạng 'rate over'")
            kind = "rate_limit"
        elif key not in {"drop", "reject", "counter", "log"}:
            raise NftParseError(f"rule {raw['handle']}: không hiểu {key}")
    comment = raw.get("comment")
    if comment is not None and not isinstance(comment, str):
        raise NftParseError(f"rule {raw['handle']}: 'comment' phải là chuỗi")
    return Rule(handle=raw["handle"], src=address["saddr"], dst=address["daddr"], kind=kind,
                comment=comment, table=f"{raw['family']} {raw['table']}", chain=raw["chain"])


def parse_rules(nft_json):
    """JSON thô của nft -> danh sách Rule drop trên các chain hook forward.

    Drop ở nơi khác vẫn có thể chặn gói đi qua gateway (prerouting, ingress, chain được jump tới):
    checker không suy được phạm vi nên báo lỗi. Riêng input/output không đụng gói forward.
    """
    if not isinstance(nft_json, dict) or not isinstance(nft_json.get("nftables"), list):
        raise NftParseError("ruleset phải là đối tượng có khóa 'nftables' (danh sách)")
    objects = nft_json["nftables"]
    every = [o["chain"] for o in objects if "chain" in o]
    chains = [c for c in every if c.get("hook") == "forward"]
    forward = {(c["family"], c["table"], c["name"]) for c in chains}
    local = {(c["family"], c["table"], c["name"]) for c in every if c.get("hook") in ("input", "output")}
    for c in every:
        if c.get("policy") == "drop" and c.get("hook") not in ("forward", "input", "output"):
            raise NftParseError(f"chain {c['table']}/{c['name']}: policy drop ngoài forward")
    rules = [Rule(handle=c["handle"], src=None, dst=None, kind="block", comment=None,
                  table=f"{c['family']} {c['table']}", chain=c["name"])
             for c in chains if c.get("policy") == "drop"]
    for o in objects:
        raw = o.get("rule")
        if not raw:
            continue
        chain = (raw["family"], raw["table"], raw["chain"])
        if chain in forward:
            rule = _parse_rule(raw)
            if rule:
                rules.append(rule)
        elif chain not in local and any("drop" in e or "reject" in e for e in raw["expr"]):
            raise NftParseError(f"rule {raw.get('handle')}: drop ở chain {raw['chain']} ngoài forward")
    seen = set()
    for r in rules:
        if r.key in seen:
            raise NftParseError(f"trùng rule {r.key} trong cùng một ruleset")
        seen.add(r.key)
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
                raise NftParseError(f"dòng {i}: thiếu 't' (giây, số): không tính được thời gian rule")
            if "ruleset" not in rec:
                raise NftParseError(f"dòng {i}: thiếu 'ruleset'")
            yield rec
