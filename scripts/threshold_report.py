"""Tổng hợp một thư mục quét ngưỡng: `python -m scripts.threshold_report <thư mục> [thư mục có benign_only nền]` ghi tong_hop.txt.

Chỉ áp các quy tắc K1-K6 đã chốt trong scripts/threshold_analysis.py; không có ngưỡng nào ở đây được chọn theo kết quả.
"""

import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List

from policies.policies import StaticRulesPolicy
from scripts import threshold_analysis as ta

# Ngưỡng hiện tại của StaticRulesPolicy (mặc định trong code) ứng với từng chỉ số của K6.
CURRENT = {"scan": "port_scan_dports_thresh", "syn_block": "syn_conns_block_thresh", "syn_rl": "syn_conns_rl_thresh",
           "http_pps": "http_pps_global_thresh", "http_conns": "http_conns_rl_thresh"}
SCENARIO_RULES = {"port_scan": ("scan",), "syn_flood": ("syn",), "http_flood": ("http_pps", "http_conns")}


def cell_key(e: Dict[str, Any]) -> str:
    return f"{e['scenario']} {e['level'] or '-'}{' 2att' if len(e['attackers']) == 2 else ''}"


def load(sweep_dir: str) -> List[Dict[str, Any]]:
    episodes = []
    for e in ta.load_index(sweep_dir):
        if not e["valid"]:
            continue
        with open(e["summary"], encoding="utf-8") as f:
            summary = json.load(f)
        rows = ta.read_rows(e["csv"])
        episodes.append({**e, "sum": summary, "rows": rows})
    return episodes


def fmt(values: List[Any], digits: int = 3) -> str:
    return "[" + ", ".join("-" if v is None else f"{v:.{digits}f}".rstrip("0").rstrip(".") for v in values) + "]"


def benign_hosts(summary: Dict[str, Any]) -> tuple:
    """Host benign đã chạy Locust; summary trước 2026-12-31 không có locust_by_host và chỉ chạy benign1."""
    return tuple(sorted(summary.get("locust_by_host") or ("benign1",)))


def mitigation_by_rate(eps: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Như mitigation_by_setting, chỉ lấy episode không đặt TTL riêng (đợt D thường)."""
    return {rate: m for (rate, ttl), m in mitigation_by_setting(eps).items() if ttl is None}


def mitigation_by_setting(eps: List[Dict[str, Any]]) -> Dict[Any, Dict[str, Any]]:
    """SPEC §12 theo từng (mức rate-limit, TTL) của đợt D. requests: từ access log (đại lượng chính); packets: counter sau drop (báo thêm).
    Mẫu số: episode No-op http_flood 200 luồng một attacker. Thiếu số request ở bất kỳ lượt nào thì requests là None, không phải 0."""
    noop = [e for e in eps if e["group"] == "A" and e["policy"] == "no_defense" and e["scenario"] == "http_flood"
            and e["level"] == "200" and len(e["attackers"]) == 1]
    result: Dict[Any, Dict[str, Any]] = {}
    keys = {(e["rate_limit_pps"], e.get("ttl")) for e in eps if e["group"] == "D" and e["scenario"] == "http_flood"}
    for rate, ttl in sorted(keys, key=lambda k: (k[0], k[1] or 0)):
        dfn = [e for e in eps if e["group"] == "D" and e["scenario"] == "http_flood" and e["rate_limit_pps"] == rate
               and e.get("ttl") == ttl]
        d_req = [e["sum"].get("web_requests_attackers") for e in dfn]
        n_req = [e["sum"].get("web_requests_attackers") for e in noop]
        have_req = None not in d_req + n_req
        result[(rate, ttl)] = {
            "requests": ta.mitigation(d_req, n_req) if have_req else None,
            "packets": ta.mitigation([ta.attack_to_web_pps(e["rows"], e["attackers"]) for e in dfn],
                                     [ta.attack_to_web_pps(e["rows"], e["attackers"]) for e in noop]),
        }
    return result


def ttl_label(ttl: Any) -> str:
    """Episode không đặt TTL riêng dùng mặc định của policy lúc chạy (30 trước 2026-12-26, 60 sau): không đoán số."""
    return f"{ttl:3d}s" if ttl else "mặc định"


def report(sweep_dir: str, baseline_dir: str = "") -> str:
    """baseline_dir: thư mục quét khác có benign_only không phòng thủ (đợt D không tự có)."""
    eps = load(sweep_dir)
    out: List[str] = [f"Thư mục: {sweep_dir}", f"Episode hợp lệ: {len(eps)} / {len(ta.load_index(sweep_dir))} trong index"]
    base_eps = load(baseline_dir) if baseline_dir else eps
    base = [e["sum"]["locust"]["rps"] for e in base_eps if e["group"] == "A" and e["scenario"] == "benign_only"]
    if not base:
        return "\n".join(out + ["Chưa có episode benign_only không phòng thủ: không tính được benign_lost."])
    baseline_rps = ta.median(base)
    base_runs = [e for e in base_eps if e["group"] == "A" and e["scenario"] == "benign_only"]
    hosts = sorted({benign_hosts(e["sum"]) for e in base_runs + eps})
    if len(hosts) > 1:          # rps cộng cả hai host: so với nền một host thì benign_lost vô nghĩa
        return "\n".join(out + [f"Nền và lượt đo chạy khác host benign {hosts}: không tính được benign_lost."])
    out.append(f"rps benign nền (benign_only, no_defense, n={len(base)}): {fmt(base, 2)} trung vị {baseline_rps:.2f}")

    for e in eps:
        s, rows = e["sum"], e["rows"]
        e["lost"] = ta.benign_lost(s["locust"]["rps"], baseline_rps)
        e["p95"] = s["locust"]["p95_latency_ms"]
        e["avail"] = ta.availability(rows)
        e["red"] = ta.reduction(rows, e["attackers"]) if e["scenario"] != "benign_only" else None
        e["first"] = ta.first_action_step(rows) if e["scenario"] != "benign_only" else None
        e["fp"] = ta.false_positive_steps(rows, attack=e["scenario"] != "benign_only")
        e["dt_max"] = max(r["step_elapsed_s"] for r in rows)

    by: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    for e in eps:
        by[(e["group"], e["policy"], e["rate_limit_pps"], cell_key(e))].append(e)

    out += ["", "== K5 gate cường độ (A, no_defense; vượt gate khi trung vị p95 >= 400ms hoặc availability < 0,95) =="]
    gate: Dict[str, bool] = {}
    for (group, policy, rl, cell), items in by.items():
        if group != "A":
            continue
        p95, av = ta.median([i["p95"] for i in items]), ta.median([i["avail"] for i in items])
        gate[cell] = ta.passes_gate(p95, av) if cell.split()[0] != "benign_only" else False
        out.append(f"{cell:24s} n={len(items)} p95_ms={fmt([i['p95'] for i in items], 1)} availability={fmt([i['avail'] for i in items])} "
                   f"benign_lost={fmt([i['lost'] for i in items])} -> {'QUA gate' if gate[cell] else 'không qua gate'}")

    out += ["", "== K1 false positive trên benign_only (số bước có action; 0 mới đạt) =="]
    for (group, policy, rl, cell), items in by.items():
        if group in ("B", "D") and cell.startswith("benign_only"):
            out.append(f"{policy:13s} fp mỗi lượt={[i['fp'] for i in items]} -> {'ĐẠT' if all(i['fp'] == 0 for i in items) else 'LOẠI'}")

    out += ["", "== K2/K3 closed-loop (B): reduction >= 0,80 và benign_lost <= 0,05 =="]
    for (group, policy, rl, cell), items in by.items():
        if group != "B" or cell.startswith("benign_only"):
            continue
        ok = all((i["red"] or 0) >= ta.REDUCTION_MIN for i in items) and all(i["lost"] <= ta.BENIGN_LOST_MAX for i in items)
        out.append(f"{policy:13s} {cell:22s} reduction={fmt([i['red'] for i in items])} benign_lost={fmt([i['lost'] for i in items])} "
                   f"bước tới action đầu={[i['first'] for i in items]} fp={[i['fp'] for i in items]} gate={'qua' if gate.get(cell) else 'không'} "
                   f"-> {'ĐẠT' if ok else 'không đạt'}")

    probe = any(e["group"] == "D" for e in eps)
    ttl_run = any(e.get("ttl") for e in eps)  # đợt TTL có hai TTL ở cùng một mức: K4 không áp dụng
    out += ["", "== K4 quét rate_limit_pps (" + ("D: rate_limit_probe" if probe else "C: static_rules") + ", http_flood 200 luồng) =="]
    per_rate: Dict[int, Dict[str, Any]] = {}
    for (group, policy, rl, cell), items in by.items():
        if group == ("D" if probe else "C") and not cell.startswith("benign_only") and not ttl_run:
            per_rate[rl] = {"reductions": [i["red"] for i in items], "benign_lost": [i["lost"] for i in items]}
            out.append(f"rate={rl:4d} reduction={fmt([i['red'] for i in items])} benign_lost={fmt([i['lost'] for i in items])} "
                       f"p95_ms={fmt([i['p95'] for i in items], 1)} bước tới action đầu={[i['first'] for i in items]}")
    pick = ta.pick_rate_limit(per_rate) if per_rate else None
    out.append(f"-> mức được chọn theo K4: {pick if pick is not None else 'không có mức đạt (không chọn)'}  (config hiện tại: 150)")

    if probe:
        out += ["", "== Mitigation theo SPEC §12 (cả cửa sổ tấn công; mẫu số = No-op cùng đợt; chưa phán đạt/không đạt) =="]
        for (rate, ttl), m in mitigation_by_setting(eps).items():
            fmt_m = lambda v: "chưa có (thiếu số request hoặc No-op)" if v is None else f"{v:.3f}"
            out.append(f"rate={rate:4d} ttl={ttl_label(ttl)} theo request (access log)={fmt_m(m['requests'])}  theo gói (báo thêm)={fmt_m(m['packets'])}")
    if not any(e["group"] == "A" for e in eps):
        return "\n".join(out)
    out += ["", "== K6 ngưỡng của static_rules (từ episode no_defense, so open-loop) =="]
    benign_series: Dict[str, List[float]] = defaultdict(list)
    for e in eps:
        if e["group"] != "A":
            continue
        for r in e["rows"]:
            for host in ta.BENIGN_HOSTS:
                for rule in ("scan", "syn", "http_pps", "http_conns"):
                    benign_series[rule].append(ta.metric(r, host, rule))
    cur = StaticRulesPolicy()
    current = {"scan": [cur.port_scan_dports_thresh], "syn": [cur.syn_conns_rl_thresh, cur.syn_conns_block_thresh],
               "http_pps": [cur.http_pps_global_thresh], "http_conns": [cur.http_conns_rl_thresh]}
    for rule in ("scan", "syn", "http_pps", "http_conns"):
        b = benign_series[rule]
        out.append(f"{rule:10s} benign: max={max(b):.1f} p99={ta.percentile(b, 0.99):.1f} (n={len(b)} bước-host); ngưỡng hiện tại {current[rule]} "
                   f"-> benign vượt: {['%s: %d bước' % (t, sum(v >= t for v in b)) for t in current[rule]]}")
    for (group, policy, rl, cell), items in by.items():
        if group != "A" or cell.startswith("benign_only"):
            continue
        for rule in SCENARIO_RULES[cell.split()[0]]:
            series = [ta.metric(r, a, rule) for i in items for r in ta.attack_window(i["rows"]) for a in (i["attackers"])]
            if not series:
                continue
            sep = ta.separability(benign_series[rule], series)
            out.append(f"  {cell:22s} {rule:10s} attack p10={sep['attack_p10']:.1f} benign_max={sep['benign_max']:.1f} -> "
                       f"{'tách được, đề xuất ' + str(sep['proposed']) if sep['separable'] else 'KHÔNG tách được'}")

    out += ["", "== Thời gian bước =="]
    out.append(f"dt lớn nhất mọi episode: {max(e['dt_max'] for e in eps):.2f}s; episode > 5,5s: "
               f"{[e['tag'] for e in eps if e['dt_max'] > 5.5][:8]}")
    out.append(f"thời gian tường mỗi episode: trung vị {ta.median([e['wall_s'] for e in eps]):.0f}s, lớn nhất {max(e['wall_s'] for e in eps):.0f}s")
    return "\n".join(out)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sweep_dir = sys.argv[1]
    text = report(sweep_dir, sys.argv[2] if len(sys.argv) > 2 else "")
    with open(os.path.join(sweep_dir, "tong_hop.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
