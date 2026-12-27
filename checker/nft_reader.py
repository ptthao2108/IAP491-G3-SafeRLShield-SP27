"""Đọc ảnh chụp ruleset nftables (`nft -j list ruleset`) cho checker độc lập (SPEC §9.1).

Module chỉ đọc dữ liệu có sẵn (dict hoặc file JSONL). Không gọi nft, không chạy lệnh nào, không dùng code của
shield/, lab/, gateway/. Chụp ruleset từ gateway nằm ở `lab/nft_snapshot.py`.
Gặp điều không hiểu được thì báo lỗi, không đoán: bỏ qua một rule là chấm sót (fail-open).

Định dạng file snapshot (JSON Lines), mỗi dòng một ảnh chụp:
  {"t": <giây, số>, "episode_id": <int hoặc null>, "step": <int hoặc null>, "ruleset": <đầu ra nft -j>}
Đuôi `.gz` thì file được nén gzip (runner ghi `snapshots_<tag>.jsonl.gz`).
Chưa cài đặt: phần tử (element) trong set có timeout. Chưa kiểm với nft thật ngoài fixture.
"""

import gzip
import ipaddress
import json
import zlib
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
    Ruleset thiếu khóa hoặc sai kiểu (KeyError, TypeError, ...) được bọc thành NftParseError, để người gọi chỉ cần
    bắt một loại lỗi; đầu vào hợp lệ cho kết quả như cũ.
    """
    if not isinstance(nft_json, dict) or not isinstance(nft_json.get("nftables"), list):
        raise NftParseError("ruleset phải là đối tượng có khóa 'nftables' (danh sách)")
    try:
        return _parse_objects(nft_json["nftables"])
    except NftParseError:
        raise
    except (KeyError, TypeError, AttributeError, IndexError, StopIteration, ValueError) as e:
        raise NftParseError(f"ruleset sai định dạng nft -j ({type(e).__name__}: {e})") from e


def _parse_objects(objects):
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


def _numbered(f):
    """enumerate(f, 1); gzip bị cắt hoặc hỏng (episode ngắt giữa chừng) thì báo lỗi, không đọc thiếu lặng lẽ."""
    try:
        yield from enumerate(f, 1)
    except (EOFError, gzip.BadGzipFile, zlib.error) as e:
        raise NftParseError(f"file gzip bị cắt hoặc hỏng ({e})") from e


def registry_networks(registry: Any) -> Optional[list]:
    """Registry của snapshot thành danh sách mạng. None nếu null, không phải danh sách, hoặc có mục không phải IP/CIDR:
    coi là không đọc được (rule có tag vẫn được tính, không bỏ sót) thay vì làm checker sập."""
    if registry is None or isinstance(registry, (str, bytes)):
        return None
    try:
        return [ipaddress.ip_network(str(s), strict=False) for s in registry]
    except (ValueError, TypeError):
        return None


def read_snapshots(path: str) -> Iterator[Dict[str, Any]]:
    """Đọc file snapshot JSONL (hoặc `.jsonl.gz`), kiểm tra từng dòng. Lỗi -> NftParseError kèm số dòng."""
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        for i, line in _numbered(f):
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
