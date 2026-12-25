"""Đọc ruleset trực tiếp từ gateway (SPEC §9.1).

Module của checker KHÔNG import shield/, lab/, gateway/: chấm độc lập với code bị chấm.
Gặp điều không hiểu được thì báo lỗi, không đoán: bỏ qua một rule là chấm sót (fail-open).
"""

import ipaddress
import json
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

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


def snapshot(container="saferl_gateway", run=subprocess.run):
    """Trả {"t": thời điểm, "nft": JSON thô của `nft -j list ruleset`} để lưu và chấm lại offline."""
    t = time.time()
    proc = run(["docker", "exec", container, "nft", "-j", "list", "ruleset"], capture_output=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"không đọc được ruleset: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return {"t": t, "nft": json.loads(proc.stdout.decode("utf-8"))}


def _address(value):
    if isinstance(value, dict) and set(value) == {"prefix"}:
        value = f"{value['prefix']['addr']}/{value['prefix']['len']}"
    if not isinstance(value, str) or value.startswith("@"):
        raise ValueError(f"không hiểu địa chỉ: {value!r}")
    return str(ipaddress.ip_network(value, strict=False))


def _parse_rule(raw):
    """Rule drop -> Rule; rule không chặn gói -> None."""
    expr = raw["expr"]
    keys = [next(iter(e)) for e in expr]
    if "drop" not in keys and "reject" not in keys:
        unknown = [k for k in keys if k not in _HARMLESS | {"match", "limit"}]
        if unknown:
            raise ValueError(f"rule {raw['handle']}: không hiểu {unknown}")
        return None

    address, kind = {"saddr": None, "daddr": None}, "block"
    for item, key in zip(expr, keys):
        if key == "match":
            match = item["match"]
            payload = match["left"].get("payload", {})
            field = payload.get("field")
            if match["op"] != "==" or payload.get("protocol") != "ip" or field not in address:
                raise ValueError(f"rule {raw['handle']}: điều kiện chưa hỗ trợ {match}")
            address[field] = _address(match["right"])
        elif key == "limit":
            if not item["limit"].get("inv"):  # chỉ hiểu "limit rate over ... drop"
                raise ValueError(f"rule {raw['handle']}: limit không phải dạng 'rate over'")
            kind = "rate_limit"
        elif key not in {"drop", "reject", "counter", "log"}:
            raise ValueError(f"rule {raw['handle']}: không hiểu {key}")
    return Rule(handle=raw["handle"], src=address["saddr"], dst=address["daddr"], kind=kind,
                comment=raw.get("comment"), table=f"{raw['family']} {raw['table']}")


def parse_rules(nft_json):
    """JSON thô của nft -> danh sách Rule drop trên các chain hook forward.

    Drop ở nơi khác vẫn có thể chặn gói đi qua gateway (prerouting, ingress, chain được jump tới):
    checker không suy được phạm vi nên báo lỗi. Riêng input/output không đụng gói forward.
    """
    objects = nft_json["nftables"]
    every = [o["chain"] for o in objects if "chain" in o]
    chains = [c for c in every if c.get("hook") == "forward"]
    forward = {(c["family"], c["table"], c["name"]) for c in chains}
    local = {(c["family"], c["table"], c["name"]) for c in every if c.get("hook") in ("input", "output")}
    for c in every:
        if c.get("policy") == "drop" and c.get("hook") not in ("forward", "input", "output"):
            raise ValueError(f"chain {c['table']}/{c['name']}: policy drop ngoài forward")
    rules = [Rule(handle=c["handle"], src=None, dst=None, kind="block", comment=None, table=f"{c['family']} {c['table']}")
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
            raise ValueError(f"rule {raw['handle']}: drop ở chain {raw['chain']} ngoài forward")
    return rules
