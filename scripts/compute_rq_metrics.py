"""Tính metric RQ2 (Attack Mitigation) & RQ3 (Benign Impact, Availability, Latency) (Task F7 — TV4).

Đặc điểm cốt lõi cho bộ 6 kịch bản (kể cả S6 Đổi vai):
  - Đọc vai máy (`benign`, `attacker`, `idle`) TRỰC TIẾP từ `host_roles` trong file kết quả
    `summary_*.json` (không gán cứng `benign1/benign2 = benign` hay `attacker1/attacker2 = attacker`).
  - Ghép mẫu số `benign_only` đúng theo `baseline_ref` (`B0` vs `B3`) và đúng số host benign
    (không bao giờ so nền khác mức tải hoặc khác số host benign).
  - Bảo toàn giá trị âm của `benign_impact` (không cắt về 0 theo SPEC §12).
  - Tự lọc bỏ episode `valid == false` và báo riêng số lượt bị loại.

Ví dụ chạy:
    python3 -m scripts.compute_rq_metrics --results-dir results/ppo_pilot results/noop_pilot --out results/rq_table
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
from collections import defaultdict
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

DEFAULT_BENIGN_HOSTS = ("benign1", "benign2")
DEFAULT_ATTACKER_HOSTS = ("attacker1", "attacker2")


def extract_roles(summary: Mapping[str, Any]) -> Dict[str, Any]:
    """Đọc danh sách host `benign` và `attacker` từ file kết quả.

    Thứ tự ưu tiên:
      1. `summary["host_roles"]` (định dạng mới v2.0 của 6 kịch bản, hỗ trợ S6 đổi vai).
      2. Trường cũ `summary["attackers"]` + `summary["benign_hosts"]` (hoặc suy ra host benign còn lại).
      3. Mặc định cũ (`benign1, benign2` và `attacker1, attacker2`) kèm `roles_source="default_fallback"`.
    """
    hr = summary.get("host_roles")
    if isinstance(hr, Mapping) and hr:
        benign_hosts: List[str] = []
        attacker_hosts: List[str] = []
        benign_ips: List[str] = []
        attacker_ips: List[str] = []
        for slot in sorted(hr.keys()):
            entry = hr[slot]
            if not isinstance(entry, Mapping):
                continue
            role = str(entry.get("role", "idle"))
            host = str(entry.get("host", slot))
            ip = str(entry.get("ip", ""))
            if role == "benign":
                benign_hosts.append(host)
                if ip:
                    benign_ips.append(ip)
            elif role == "attacker":
                attacker_hosts.append(host)
                if ip:
                    attacker_ips.append(ip)
        return {
            "benign_hosts": benign_hosts,
            "attacker_hosts": attacker_hosts,
            "benign_ips": benign_ips,
            "attacker_ips": attacker_ips,
            "roles_source": "host_roles",
        }

    # Fallback cho log cũ chưa có `host_roles`
    raw_attackers = summary.get("attackers")
    raw_benigns = summary.get("benign_hosts")
    if isinstance(raw_attackers, list):
        attacker_hosts = [str(h) for h in raw_attackers]
        if isinstance(raw_benigns, list):
            benign_hosts = [str(h) for h in raw_benigns]
        else:
            wr = summary.get("web_requests_by_host") or {}
            active_default_benigns = [
                h for h in DEFAULT_BENIGN_HOSTS
                if h not in attacker_hosts and (not wr or wr.get(h, 0) > 0)
            ]
            benign_hosts = active_default_benigns or [h for h in DEFAULT_BENIGN_HOSTS if h not in attacker_hosts]
        return {
            "benign_hosts": benign_hosts,
            "attacker_hosts": attacker_hosts,
            "benign_ips": [],
            "attacker_ips": [],
            "roles_source": "legacy_fields",
        }

    return {
        "benign_hosts": list(DEFAULT_BENIGN_HOSTS),
        "attacker_hosts": list(DEFAULT_ATTACKER_HOSTS),
        "benign_ips": [],
        "attacker_ips": [],
        "roles_source": "default_fallback",
    }


def _baseline_key(summary: Mapping[str, Any], num_benign_hosts: int) -> Tuple[str, int]:
    """Khóa ghép mẫu số benign_only: `(baseline_ref, num_benign_hosts)`."""
    ref = summary.get("baseline_ref")
    if not ref and isinstance(summary.get("benign"), Mapping):
        ref = summary["benign"].get("baseline_ref")
    if not ref:
        users = None
        if isinstance(summary.get("benign"), Mapping):
            users = summary["benign"].get("users_per_host")
        elif "benign_users_per_host" in summary:
            users = summary["benign_users_per_host"]
        ref = "B3" if (users is not None and int(users) >= 50) else "B0"
    return (str(ref), int(num_benign_hosts))


def _method_name(summary: Mapping[str, Any]) -> str:
    pol = str(summary.get("policy", "unknown"))
    if pol in ("no_defense", "noop"):
        return "noop"
    shield = bool(summary.get("use_shield", False))
    if pol in ("static", "static_rules"):
        return "static_shield" if shield else "static"
    if pol == "ppo":
        return "ppo_shield" if shield else "ppo_noshield"
    return f"{pol}_{'shield' if shield else 'noshield'}"


def _scenario_key(summary: Mapping[str, Any]) -> str:
    if summary.get("scenario_code"):
        return str(summary["scenario_code"])
    return str(summary.get("scenario", "unknown"))


def _read_step_csv_metrics(summary: Mapping[str, Any], summary_path: str, attacker_hosts: Sequence[str]) -> Dict[str, Optional[float]]:
    """Đọc thêm `availability`, `probe_p95_ms`, và lưu lượng post-drop theo đúng `attacker_hosts` nếu có CSV."""
    csv_ref = summary.get("step_csv")
    if not csv_ref:
        return {"availability": None, "probe_p95_ms": None, "attack_post_tot_pps": None, "attack_post_scan_pps": None}

    norm_ref = str(csv_ref).replace("\\", os.sep)
    candidates = [
        norm_ref,
        os.path.join(os.path.dirname(os.path.abspath(summary_path)), os.path.basename(norm_ref)),
    ]
    csv_path = next((p for p in candidates if os.path.isfile(p)), None)
    if csv_path is None:
        return {"availability": None, "probe_p95_ms": None, "attack_post_tot_pps": None, "attack_post_scan_pps": None}

    health_ok: List[float] = []
    probe_lat: List[float] = []
    post_tot: List[float] = []
    post_scan: List[float] = []

    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("health_ok") not in (None, ""):
                try:
                    health_ok.append(float(row["health_ok"]))
                except ValueError:
                    pass
            if row.get("health_latency_ms") not in (None, ""):
                try:
                    probe_lat.append(float(row["health_latency_ms"]))
                except ValueError:
                    pass
            if attacker_hosts:
                pt_sum = 0.0
                ps_sum = 0.0
                has_pt = False
                has_ps = False
                for h in attacker_hosts:
                    v_tot = row.get(f"{h}_post_tot_pps")
                    v_scan = row.get(f"{h}_post_scan_pps")
                    if v_tot not in (None, ""):
                        pt_sum += float(v_tot)
                        has_pt = True
                    if v_scan not in (None, ""):
                        ps_sum += float(v_scan)
                        has_ps = True
                if has_pt:
                    post_tot.append(pt_sum)
                if has_ps:
                    post_scan.append(ps_sum)

    return {
        "availability": float(np.mean(health_ok)) if health_ok else None,
        "probe_p95_ms": float(np.percentile(probe_lat, 95)) if probe_lat else None,
        "attack_post_tot_pps": float(np.mean(post_tot)) if post_tot else None,
        "attack_post_scan_pps": float(np.mean(post_scan)) if post_scan else None,
    }


def extract_episode_record(summary: Mapping[str, Any], summary_path: str = "") -> Dict[str, Any]:
    """Chuẩn hóa một file `summary_*.json` thành bản ghi episode đọc vai máy trực tiếp từ kết quả."""
    roles = extract_roles(summary)
    benign_hosts = roles["benign_hosts"]
    attacker_hosts = roles["attacker_hosts"]

    wr = summary.get("web_requests_by_host") or {}
    locust = summary.get("locust") or {}

    # Benign good requests theo đúng danh sách `benign_hosts` đọc từ kết quả
    if wr and any(h in wr for h in benign_hosts):
        benign_good = float(sum(float(wr.get(h, 0.0)) for h in benign_hosts))
    else:
        benign_good = float(locust.get("requests", 0.0)) - float(locust.get("failures", 0.0))

    # Attack requests tới web theo đúng danh sách `attacker_hosts` đọc từ kết quả
    if wr and any(h in wr for h in attacker_hosts):
        attack_requests = float(sum(float(wr.get(h, 0.0)) for h in attacker_hosts))
    else:
        attack_requests = float(summary.get("web_requests_attackers", 0.0))

    step_metrics = _read_step_csv_metrics(summary, summary_path, attacker_hosts)
    avail = summary.get("availability")
    if avail is None:
        avail = step_metrics["availability"]

    loc_req = float(locust.get("requests", 0.0))
    loc_fail = float(locust.get("failures", 0.0))
    benign_error_rate = (loc_fail / loc_req) if loc_req > 0 else 0.0

    scenario_code = _scenario_key(summary)
    attack_type = str(summary.get("scenario", "none"))
    if isinstance(summary.get("attack"), Mapping) and summary["attack"].get("type"):
        attack_type = str(summary["attack"]["type"])

    return {
        "file": summary_path,
        "tag": str(summary.get("tag", os.path.basename(summary_path))),
        "valid": bool(summary.get("valid", True)),
        "scenario_code": scenario_code,
        "attack_type": attack_type,
        "method": _method_name(summary),
        "scenario_seed": summary.get("scenario_seed"),
        "roles_source": roles["roles_source"],
        "benign_hosts": benign_hosts,
        "attacker_hosts": attacker_hosts,
        "baseline_key": _baseline_key(summary, len(benign_hosts)),
        "is_benign_only": (attack_type in ("benign_only", "none") or scenario_code in ("B0", "B3")),
        "benign_good": benign_good,
        "benign_error_rate": benign_error_rate,
        "benign_p95_ms": float(locust["p95_latency_ms"]) if locust.get("p95_latency_ms") is not None else None,
        "attack_requests": attack_requests,
        "attack_post_tot_pps": step_metrics["attack_post_tot_pps"],
        "attack_post_scan_pps": step_metrics["attack_post_scan_pps"],
        "availability": float(avail) if avail is not None else None,
        "probe_p95_ms": step_metrics["probe_p95_ms"],
    }


def compute_rq_table(records: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Tính bảng RQ2 & RQ3 từ danh sách bản ghi episode đã trích xuất."""
    valid_recs = [r for r in records if r["valid"]]
    invalid_recs = [r for r in records if not r["valid"]]

    # 1) Mẫu số benign_only theo (baseline_ref, num_benign_hosts)
    benign_baselines: Dict[Tuple[str, int], List[float]] = defaultdict(list)
    for r in valid_recs:
        if r["is_benign_only"] and r["benign_good"] > 0:
            benign_baselines[tuple(r["baseline_key"])].append(float(r["benign_good"]))
    benign_denom = {k: float(np.mean(v)) for k, v in benign_baselines.items()}

    # 2) Mẫu số No-op theo scenario_code (cho RQ2 mitigation)
    noop_attack_reqs: Dict[str, List[float]] = defaultdict(list)
    noop_post_scan: Dict[str, List[float]] = defaultdict(list)
    noop_post_tot: Dict[str, List[float]] = defaultdict(list)
    for r in valid_recs:
        if not r["is_benign_only"] and r["method"] == "noop":
            sc = r["scenario_code"]
            if r["attack_requests"] > 0:
                noop_attack_reqs[sc].append(float(r["attack_requests"]))
            if r["attack_post_scan_pps"] is not None and r["attack_post_scan_pps"] > 0:
                noop_post_scan[sc].append(float(r["attack_post_scan_pps"]))
            if r["attack_post_tot_pps"] is not None and r["attack_post_tot_pps"] > 0:
                noop_post_tot[sc].append(float(r["attack_post_tot_pps"]))

    # 3) Nhóm theo (scenario_code, method)
    grouped: Dict[Tuple[str, str], List[Mapping[str, Any]]] = defaultdict(list)
    for r in valid_recs:
        grouped[(r["scenario_code"], r["method"])].append(r)

    rows: List[Dict[str, Any]] = []
    for (sc, method), items in sorted(grouped.items()):
        attack_type = items[0]["attack_type"]
        is_bo = items[0]["is_benign_only"]

        # RQ2 Mitigation
        mitigation_vals: List[float] = []
        rq2_note = "ok"
        if is_bo:
            rq2_note = "benign_only"
        elif attack_type == "syn_flood":
            rq2_note = "rq3_overreaction_only(#37)"
        elif attack_type == "port_scan":
            denom_list = noop_post_scan.get(sc) or noop_post_tot.get(sc)
            if denom_list:
                denom = float(np.mean(denom_list))
                for it in items:
                    v = it["attack_post_scan_pps"] if it["attack_post_scan_pps"] is not None else it["attack_post_tot_pps"]
                    if v is not None:
                        mitigation_vals.append(1.0 - float(v) / denom)
            else:
                rq2_note = "missing_noop_baseline"
        else:  # http_flood
            denom_list = noop_attack_reqs.get(sc)
            if denom_list:
                denom = float(np.mean(denom_list))
                for it in items:
                    mitigation_vals.append(1.0 - float(it["attack_requests"]) / denom)
            else:
                rq2_note = "missing_noop_baseline"

        # RQ3 Benign impact (bảo toàn số âm, không cắt về 0, ghép đúng baseline_key)
        benign_impact_vals: List[float] = []
        for it in items:
            bkey = tuple(it["baseline_key"])
            if bkey in benign_denom and benign_denom[bkey] > 0:
                benign_impact_vals.append(1.0 - float(it["benign_good"]) / benign_denom[bkey])

        avail_vals = [float(it["availability"]) for it in items if it["availability"] is not None]
        p95_vals = [float(it["benign_p95_ms"]) for it in items if it["benign_p95_ms"] is not None]
        probe_p95_vals = [float(it["probe_p95_ms"]) for it in items if it["probe_p95_ms"] is not None]
        err_vals = [float(it["benign_error_rate"]) for it in items]

        def _ms(vals: List[float]) -> Tuple[Optional[float], Optional[float]]:
            if not vals:
                return (None, None)
            mean = round(float(np.mean(vals)), 4)
            std = round(float(np.std(vals, ddof=1)), 4) if len(vals) > 1 else 0.0
            return (mean, std)

        m_mean, m_std = _ms(mitigation_vals)
        b_mean, b_std = _ms(benign_impact_vals)
        a_mean, a_std = _ms(avail_vals)
        lat_mean, lat_std = _ms(p95_vals)
        probe_mean, _ = _ms(probe_p95_vals)
        err_mean, _ = _ms(err_vals)

        rows.append({
            "scenario_code": sc,
            "attack_type": attack_type,
            "method": method,
            "n": len(items),
            "roles_sources": sorted({it["roles_source"] for it in items}),
            "rq2_mitigation_mean": m_mean,
            "rq2_mitigation_std": m_std,
            "rq2_note": rq2_note,
            "rq3_benign_impact_mean": b_mean,
            "rq3_benign_impact_std": b_std,
            "rq3_benign_error_rate": err_mean,
            "rq3_availability_mean": a_mean,
            "rq3_availability_std": a_std,
            "rq3_benign_p95_ms_mean": lat_mean,
            "rq3_benign_p95_ms_std": lat_std,
            "rq3_probe_p95_ms_mean": probe_mean,
        })

    return {
        "total_files": len(records),
        "valid_episodes": len(valid_recs),
        "invalid_episodes": len(invalid_recs),
        "benign_baselines": {f"{k[0]}_n{k[1]}": round(v, 2) for k, v in sorted(benign_denom.items())},
        "note": "n=3 chỉ mang ý nghĩa mô tả (SPEC §11); benign_impact giữ nguyên số âm theo SPEC §12.",
        "rows": rows,
    }


def load_summaries_from_dirs(dirs: Sequence[str]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for d in dirs:
        pattern = os.path.join(d, "**", "summary*.json")
        for path in sorted(glob.glob(pattern, recursive=True)):
            ap = os.path.abspath(path)
            if ap in seen:
                continue
            seen.add(ap)
            with open(ap, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and ("policy" in data or "scenario" in data):
                records.append(extract_episode_record(data, ap))
    return records


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Tính bảng metric RQ2/RQ3 đọc host_roles từ file kết quả")
    ap.add_argument("--results-dir", nargs="+", required=True, help="Một hoặc nhiều thư mục chứa summary*.json")
    ap.add_argument("--out", default=None, help="Thư mục xuất rq_metrics.json và rq_metrics.csv")
    args = ap.parse_args(argv)

    records = load_summaries_from_dirs(args.results_dir)
    report = compute_rq_table(records)

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "rq_metrics.json"), "w", encoding="utf-8", newline="\n") as jf:
            json.dump(report, jf, indent=2, ensure_ascii=False)
            jf.write("\n")
        if report["rows"]:
            csv_path = os.path.join(args.out, "rq_metrics.csv")
            fields = list(report["rows"][0].keys())
            with open(csv_path, "w", encoding="utf-8", newline="\n") as cf:
                w = csv.DictWriter(cf, fieldnames=fields)
                w.writeheader()
                for r in report["rows"]:
                    row_copy = dict(r)
                    row_copy["roles_sources"] = ",".join(r["roles_sources"])
                    w.writerow(row_copy)

    print(
        f"Tổng file: {report['total_files']} | Hợp lệ: {report['valid_episodes']} | "
        f"Loại: {report['invalid_episodes']} | Baselines: {report['benign_baselines']}"
    )
    print(f"{'Scenario':10s} {'Method':14s} {'n':>2s} | {'Mitig':>8s} | {'BenLost':>8s} | {'Avail':>6s} | {'p95(ms)':>8s}")
    print("-" * 74)
    for r in report["rows"]:
        fmt = lambda v: f"{v:.4f}" if isinstance(v, float) else "   -  "
        fmt_ms = lambda v: f"{v:.1f}" if isinstance(v, float) else "   -  "
        print(
            f"{r['scenario_code']:10s} {r['method']:14s} {r['n']:2d} | "
            f"{fmt(r['rq2_mitigation_mean']):>8s} | {fmt(r['rq3_benign_impact_mean']):>8s} | "
            f"{fmt(r['rq3_availability_mean']):>6s} | {fmt_ms(r['rq3_benign_p95_ms_mean']):>8s}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
