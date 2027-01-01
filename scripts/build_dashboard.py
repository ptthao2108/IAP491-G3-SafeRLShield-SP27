"""Tạo Dashboard HTML tĩnh cho metric hiệu năng RQ2 & RQ3 (Task F7 — TV4).

- Chỉ đọc dữ liệu từ `results/` (chặn tường minh mọi đường dẫn chứa `test_private`).
- Tái sử dụng `scripts/compute_rq_metrics.py` (đọc vai máy từ `host_roles`, ghép nền `B0`/`B3`).
- Hiển thị đầy đủ bảng Availability, Benign Impact, Latency (p95 benign & probe), Mitigation,
  biểu đồ so sánh SVG nội tuyến, và ghi chú bắt buộc: `n = 3 chỉ mang ý nghĩa mô tả`.

Ví dụ chạy:
    python3 -m scripts.build_dashboard \
      --results-dir results/ppo_pilot results/noop_pilot results/overnight_20261229 \
      --out results/dashboard
"""
from __future__ import annotations

import argparse
import html
import json
import os
from typing import Any, Dict, List, Mapping, Optional, Sequence

from scripts.compute_rq_metrics import compute_rq_table, load_summaries_from_dirs

STAT_NOTE = (
    "Lưu ý thống kê (SPEC §11 & §12): n=3 chỉ mang ý nghĩa mô tả (mean ± std), "
    "không dùng để kết luận ý nghĩa thống kê. Chỉ số benign_impact giữ nguyên giá trị âm "
    "(không cắt về 0). Dashboard chỉ đọc dữ liệu từ results/, không đọc test_private/."
)


def _assert_not_private(dirs: Sequence[str]) -> None:
    for d in dirs:
        parts = os.path.normpath(d).replace("\\", "/").split("/")
        if "test_private" in parts:
            raise ValueError(f"Cấm đọc thư mục test_private/ trong dashboard: {d!r}")


def _fmt_mean_std(mean: Optional[float], std: Optional[float], digits: int = 4, suffix: str = "") -> str:
    if mean is None:
        return "—"
    if std is None or std == 0.0:
        return f"{mean:.{digits}f}{suffix}"
    return f"{mean:.{digits}f} ± {std:.{digits}f}{suffix}"


def _svg_bar_chart(title: str, items: List[tuple[str, float, str]], max_val: float, unit: str = "") -> str:
    """Vẽ biểu đồ cột ngang bằng SVG thuần (không cần thư viện ngoài)."""
    if not items:
        return f"<div class='card'><h3>{html.escape(title)}</h3><p class='muted'>Chưa có dữ liệu.</p></div>"
    bar_h = 26
    gap = 10
    label_w = 190
    chart_w = 320
    pad_r = 75
    svg_w = label_w + chart_w + pad_r
    svg_h = 20 + len(items) * (bar_h + gap)
    scale_max = max(max_val, max((abs(v) for _, v, _ in items), default=1.0), 1e-6)

    bars: List[str] = []
    for idx, (label, val, color) in enumerate(items):
        y = 10 + idx * (bar_h + gap)
        w = max(2.0, min(chart_w, (max(0.0, val) / scale_max) * chart_w))
        val_txt = f"{val:.3f}{unit}" if unit == "" else f"{val:.1f}{unit}"
        bars.append(
            f"<text x='{label_w - 8}' y='{y + 17}' text-anchor='end' class='svg-lbl'>{html.escape(label)}</text>"
            f"<rect x='{label_w}' y='{y}' width='{w:.1f}' height='{bar_h}' rx='4' fill='{color}' />"
            f"<text x='{label_w + w + 6:.1f}' y='{y + 17}' class='svg-val'>{html.escape(val_txt)}</text>"
        )
    return (
        f"<div class='card'><h3>{html.escape(title)}</h3>"
        f"<svg viewBox='0 0 {svg_w} {svg_h}' width='100%' height='{svg_h}' role='img' aria-label='{html.escape(title)}'>"
        + "".join(bars)
        + "</svg></div>"
    )


def render_dashboard_html(report: Mapping[str, Any], title: str = "SafeRL-Shield — Dashboard Hiệu năng RQ2 & RQ3") -> str:
    rows: List[Mapping[str, Any]] = list(report.get("rows") or [])
    baselines = report.get("benign_baselines") or {}

    color_map = {
        "noop": "#64748b",
        "static": "#0284c7",
        "static_shield": "#0369a1",
        "ppo_noshield": "#d97706",
        "ppo_shield": "#16a34a",
    }

    # Dữ liệu biểu đồ
    mitig_items = [
        (f"{r['scenario_code']} / {r['method']}", float(r["rq2_mitigation_mean"]), color_map.get(r["method"], "#4f46e5"))
        for r in rows if r.get("rq2_mitigation_mean") is not None
    ]
    lat_items = [
        (f"{r['scenario_code']} / {r['method']}", float(r["rq3_benign_p95_ms_mean"]), color_map.get(r["method"], "#4f46e5"))
        for r in rows if r.get("rq3_benign_p95_ms_mean") is not None
    ]

    # Bảng RQ2
    rq2_trs: List[str] = []
    for r in rows:
        rq2_trs.append(
            "<tr>"
            f"<td><code>{html.escape(str(r['scenario_code']))}</code></td>"
            f"<td>{html.escape(str(r['attack_type']))}</td>"
            f"<td><strong>{html.escape(str(r['method']))}</strong></td>"
            f"<td class='num'>{int(r['n'])}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq2_mitigation_mean'), r.get('rq2_mitigation_std'), 4)}</td>"
            f"<td>{html.escape(str(r.get('rq2_note', '')))}</td>"
            "</tr>"
        )

    # Bảng RQ3 (Availability, Benign Impact, Latency)
    rq3_trs: List[str] = []
    for r in rows:
        rq3_trs.append(
            "<tr>"
            f"<td><code>{html.escape(str(r['scenario_code']))}</code></td>"
            f"<td><strong>{html.escape(str(r['method']))}</strong></td>"
            f"<td class='num'>{int(r['n'])}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq3_availability_mean'), r.get('rq3_availability_std'), 4)}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq3_benign_impact_mean'), r.get('rq3_benign_impact_std'), 4)}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq3_benign_error_rate'), 0.0, 4)}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq3_benign_p95_ms_mean'), r.get('rq3_benign_p95_ms_std'), 1, ' ms')}</td>"
            f"<td class='num'>{_fmt_mean_std(r.get('rq3_probe_p95_ms_mean'), 0.0, 1, ' ms')}</td>"
            f"<td><code>{html.escape(','.join(r.get('roles_sources') or []))}</code></td>"
            "</tr>"
        )

    bl_txt = ", ".join(f"{k}: {v}" for k, v in baselines.items()) if baselines else "Chưa có lượt benign_only"

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ margin: 0 0 8px 0; font-size: 24px; }}
  h2 {{ margin: 24px 0 10px 0; font-size: 18px; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }}
  h3 {{ margin: 0 0 10px 0; font-size: 15px; }}
  .notice {{ background: #fef3c7; border-left: 4px solid #d97706; padding: 12px 16px; border-radius: 6px; margin: 14px 0 20px 0; font-size: 14px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }}
  .kpi .lbl {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .charts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 16px; margin: 16px 0; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
  .svg-lbl {{ font-size: 12px; fill: #334155; }}
  .svg-val {{ font-size: 12px; font-weight: 600; fill: #0f172a; }}
  .muted {{ color: #64748b; font-size: 13px; }}
  footer {{ margin-top: 28px; font-size: 12.5px; color: #475569; border-top: 1px solid #e2e8f0; padding-top: 12px; }}
</style>
</head>
<body>
<div class="container">
  <h1>{html.escape(title)}</h1>
  <div class="notice"><strong>{html.escape(STAT_NOTE)}</strong></div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Tổng file summary</div><div class="val">{int(report.get('total_files', 0))}</div></div>
    <div class="kpi"><div class="lbl">Episode hợp lệ</div><div class="val">{int(report.get('valid_episodes', 0))}</div></div>
    <div class="kpi"><div class="lbl">Episode bị loại (valid=false)</div><div class="val">{int(report.get('invalid_episodes', 0))}</div></div>
    <div class="kpi"><div class="lbl">Mẫu số Benign-only (req)</div><div class="val" style="font-size:15px">{html.escape(bl_txt)}</div></div>
  </div>

  <div class="charts">
    {_svg_bar_chart("RQ2 — Attack Mitigation theo phương án (cao hơn = tốt hơn)", mitig_items, 1.0)}
    {_svg_bar_chart("RQ3 — Benign p95 Latency (ms, thấp hơn = tốt hơn)", lat_items, 1000.0, " ms")}
  </div>

  <h2>Bảng RQ3 — Service Availability, Benign Impact &amp; Latency</h2>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Kịch bản</th><th>Phương án</th><th class="num">n</th>
          <th class="num">Availability (mean ± std)</th>
          <th class="num">Benign Impact (mean ± std)</th>
          <th class="num">Benign Error Rate</th>
          <th class="num">Benign p95 Latency</th>
          <th class="num">Probe p95 Latency</th>
          <th>Nguồn vai máy</th>
        </tr>
      </thead>
      <tbody>{''.join(rq3_trs)}</tbody>
    </table>
  </div>

  <h2>Bảng RQ2 — Attack Mitigation</h2>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Kịch bản</th><th>Loại tấn công</th><th>Phương án</th><th class="num">n</th>
          <th class="num">Attack Mitigation (mean ± std)</th><th>Ghi chú RQ2</th>
        </tr>
      </thead>
      <tbody>{''.join(rq2_trs)}</tbody>
    </table>
  </div>

  <footer>
    <p>{html.escape(STAT_NOTE)}</p>
  </footer>
</div>
</body>
</html>
"""


def build_dashboard(
    *,
    results_dirs: Sequence[str],
    out_dir: str,
    title: str = "SafeRL-Shield — Dashboard Hiệu năng RQ2 & RQ3",
) -> Dict[str, str]:
    _assert_not_private(results_dirs)
    records = load_summaries_from_dirs(results_dirs)
    report = compute_rq_table(records)

    os.makedirs(out_dir, exist_ok=True)
    html_path = os.path.join(out_dir, "index.html")
    json_path = os.path.join(out_dir, "rq_metrics.json")

    with open(html_path, "w", encoding="utf-8", newline="\n") as hf:
        hf.write(render_dashboard_html(report, title=title))
    with open(json_path, "w", encoding="utf-8", newline="\n") as jf:
        json.dump(report, jf, indent=2, ensure_ascii=False)
        jf.write("\n")

    return {"html": html_path, "json": json_path}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Xuất Dashboard HTML tĩnh cho RQ2/RQ3 (chỉ đọc results/)")
    ap.add_argument("--results-dir", nargs="+", required=True, help="Thư mục kết quả dưới results/")
    ap.add_argument("--out", required=True, help="Thư mục xuất index.html và rq_metrics.json")
    ap.add_argument("--title", default="SafeRL-Shield — Dashboard Hiệu năng RQ2 & RQ3")
    args = ap.parse_args(argv)

    paths = build_dashboard(results_dirs=args.results_dir, out_dir=args.out, title=args.title)
    print(f"Đã xuất dashboard tại: {paths['html']}")
    print(f"Dữ liệu JSON tại:      {paths['json']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
