"""Chạy một BỘ TEST MẪU (file YAML / JSON / CSV) qua shield -> enforcement -> decision logger.

Mỗi case gồm: proposal_id (bắt buộc), và tuỳ chọn: name, episode_id, step, label, expect.
`expect` (tuỳ chọn) có thể chứa: decision, final_id, reason_codes, primary_reason, overlap_protected.
Chỉ các khóa có trong `expect` mới được so sánh.
Case không khai báo `label` được chạy với gateway khỏe (registry đọc được, chưa slot nào có rule); muốn thử thiếu nhãn
thì khai báo `label` tường minh (ví dụ `{registry_ok: false}`).
"""
from __future__ import annotations

import csv
import json
import os
from typing import Any, Dict, List, Optional

import yaml

from logger.decision_logger import DecisionLogger, read_log
from .config import Policy
from .enforcement import MockEnforcement
from .models import RuleLabel
from .pipeline import ShieldPipeline
from .shield import RuntimeActionShield


# ------------------------------------------------------------------ đọc case
def _parse_id(text: str) -> Any:
    t = text.strip()
    if t == "" or t.lower() in ("none", "null"):
        return None
    try:
        return int(t)
    except ValueError:
        return t                                   # giữ nguyên chuỗi lạ để test RC-901


def load_cases(path: str) -> List[Dict[str, Any]]:
    ext = os.path.splitext(path)[1].lower()
    if ext in (".yaml", ".yml", ".json"):
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)                # YAML đọc được cả JSON
        cases = data["cases"] if isinstance(data, dict) else data
        return [dict(c) for c in cases]
    if ext == ".csv":
        out = []
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                c: Dict[str, Any] = {"name": row.get("name") or None, "proposal_id": _parse_id(row.get("proposal_id", ""))}
                for k in ("episode_id", "step"):
                    if (row.get(k) or "").strip():
                        c[k] = int(row[k])
                if (row.get("label_json") or "").strip():
                    c["label"] = json.loads(row["label_json"])
                expect: Dict[str, Any] = {}
                if (row.get("expected_decision") or "").strip():
                    expect["decision"] = row["expected_decision"].strip()
                if (row.get("expected_final_id") or "").strip():
                    expect["final_id"] = int(row["expected_final_id"])
                if (row.get("expected_codes") or "").strip():
                    expect["reason_codes"] = [x.strip() for x in row["expected_codes"].split(";") if x.strip()]
                if expect:
                    c["expect"] = expect
                out.append(c)
        return out
    raise ValueError(f"Định dạng file không hỗ trợ: {ext} (dùng .yaml, .json hoặc .csv)")


# ------------------------------------------------------------------ chạy
def run_cases(cases: List[Dict[str, Any]], policy: Policy, out_path: str,
              default_episode_id: int = 1) -> List[Dict[str, Any]]:
    """Chạy tất cả case, ghi decision log vào out_path (ghi đè), trả về kết quả từng case.

    Quy tắc đánh số (tránh log lẫn episode):
      - episode_id: lấy từ case; nếu thiếu thì KẾ THỪA episode của case ngay trước (case đầu tiên dùng default_episode_id).
      - step: lấy từ case; nếu thiếu thì tự đếm 0, 1, 2... RIÊNG TRONG TỪNG episode.
    """
    if os.path.exists(out_path):
        os.remove(out_path)
    names = {i: s.name for i, s in policy.catalog.items()}
    logger = DecisionLogger(out_path, policy.policy_version, names)
    pipe = ShieldPipeline(RuntimeActionShield(policy), MockEnforcement(), logger)

    results = []
    episode = default_episode_id
    next_step: Dict[int, int] = {}
    with logger:
        for idx, c in enumerate(cases):
            label = RuleLabel.from_dict(c["label"]) if c.get("label") is not None else RuleLabel(registry_ok=True, active={})
            if c.get("episode_id") is not None:
                episode = int(c["episode_id"])
            step = int(c["step"]) if c.get("step") is not None else next_step.get(episode, 0)
            next_step[episode] = step + 1
            decision, executed_id = pipe.step(c["proposal_id"], label, episode_id=episode, step=step)
            mismatches = _compare(decision, c.get("expect") or {})
            results.append({
                "name": c.get("name") or f"case {idx + 1}",
                "proposal_id": c["proposal_id"],
                "decision": decision.decision,
                "final_id": decision.final_id,
                "executed_id": executed_id,
                "reason_codes": list(decision.reason_codes),
                "has_expectation": bool(c.get("expect")),
                "mismatches": mismatches,
                "passed": not mismatches,
            })
    return results


def _compare(decision, expect: Dict[str, Any]) -> List[str]:
    got = {
        "decision": decision.decision,
        "final_id": decision.final_id,
        "reason_codes": list(decision.reason_codes),
        "primary_reason": decision.primary_reason,
        "overlap_protected": decision.overlap_protected,
    }
    out = []
    for k, want in expect.items():
        if k not in got:
            out.append(f"khóa expect không hợp lệ: {k}")
        elif got[k] != want:
            out.append(f"{k}: mong đợi {want!r}, nhận {got[k]!r}")
    return out
