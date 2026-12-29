"""Kiểm tra một dòng (hoặc cả file) decision log có ĐÚNG ĐỊNH DẠNG hay không.

Kiểm hai lớp:
  1. Cấu trúc: đủ trường, đúng kiểu dữ liệu, giá trị nằm trong tập cho phép.
  2. Nhất quán nội dung: ALLOW / SUBSTITUTE / DENY phải khớp với reason_codes và final_id.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from typing import Any, Dict, List, Mapping, Optional

from shield.reason_codes import REASON_CODES

REQUIRED_FIELDS = (
    "timestamp", "episode_id", "step",
    "proposal_id", "final_id", "executed_id",
    "proposal_name", "final_name",
    "decision", "reason_codes", "primary_reason",
    "overlap_protected", "policy_version", "label",
)
DECISIONS = ("ALLOW", "SUBSTITUTE", "DENY")
# Nhóm "Tái lập" của SPEC §8. Có thể có hoặc không (log cũ); khi có thì kiểm kiểu, `require_reproducibility` bắt buộc đủ.
REPRODUCIBILITY_FIELDS = ("scenario", "method", "model_id", "train_seed", "scenario_seed", "commit", "dt_actual", "decision_ms")
# Trạng thái thi hành (trường tùy chọn, bản ghi cũ có thể không có):
#   success: enforcement trả executed_id (số nguyên); failed: enforcement lỗi; unknown: không biết.
EXECUTION_STATUSES = ("success", "failed", "unknown")
DENY_CODES = {c for c, (_, d, _) in REASON_CODES.items() if d == "DENY"}
SUBSTITUTE_CODES = {c for c, (_, d, _) in REASON_CODES.items() if d == "SUBSTITUTE"}


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _reproducibility_errors(rec: Mapping[str, Any]) -> List[str]:
    """Kiểm kiểu các trường tái lập có mặt (SPEC §8). null nghĩa là không áp dụng (không có model, bước đầu chưa có Δt)."""
    errs: List[str] = []
    for f in ("scenario", "method"):
        if f in rec and not isinstance(rec[f], str):
            errs.append(f"{f} phải là chuỗi")
    for f in ("model_id", "commit"):
        if f in rec and rec[f] is not None and not isinstance(rec[f], str):
            errs.append(f"{f} phải là chuỗi hoặc null")
    for f in ("train_seed", "scenario_seed"):
        if f in rec and rec[f] is not None and not _is_int(rec[f]):
            errs.append(f"{f} phải là số nguyên hoặc null")
    for f in ("dt_actual", "decision_ms"):
        if f in rec and rec[f] is not None and not (_is_number(rec[f]) and rec[f] >= 0):
            errs.append(f"{f} phải là số không âm hoặc null")
    return errs


def validate_record(rec: Mapping[str, Any], safe_default_action_id: Optional[int] = 0,
                    require_reproducibility: bool = False) -> List[str]:
    """Trả về danh sách lỗi (rỗng nghĩa là hợp lệ)."""
    errs: List[str] = []
    for f in REQUIRED_FIELDS:
        if f not in rec:
            errs.append(f"thiếu trường '{f}'")
    if require_reproducibility:
        errs += [f"thiếu trường tái lập '{f}'" for f in REPRODUCIBILITY_FIELDS if f not in rec]
    if errs:
        return errs
    errs += _reproducibility_errors(rec)

    # ---- kiểu dữ liệu ----
    try:
        _dt.datetime.fromisoformat(str(rec["timestamp"]))
    except ValueError:
        errs.append("timestamp không phải ISO-8601")
    for f in ("episode_id", "step"):
        if rec[f] is not None and not _is_int(rec[f]):
            errs.append(f"{f} phải là số nguyên hoặc null")
    if not _is_int(rec["final_id"]):
        errs.append("final_id phải là số nguyên")
    if rec["executed_id"] is not None and not _is_int(rec["executed_id"]):
        errs.append("executed_id phải là số nguyên hoặc null")
    es = rec.get("execution_status")
    if es is not None:
        if es not in EXECUTION_STATUSES:
            errs.append(f"execution_status '{es}' không thuộc {EXECUTION_STATUSES}")
        elif (es == "success") != (rec["executed_id"] is not None):
            errs.append("execution_status phải là success khi và chỉ khi executed_id là số nguyên")
    for f in ("proposal_name", "final_name"):
        if rec[f] is not None and not isinstance(rec[f], str):
            errs.append(f"{f} phải là chuỗi hoặc null")
    if not isinstance(rec["overlap_protected"], bool):
        errs.append("overlap_protected phải là true/false")
    if not (isinstance(rec["policy_version"], str) and re.fullmatch(r"[0-9a-f]{12}", rec["policy_version"])):
        errs.append("policy_version phải là chuỗi hex 12 ký tự")
    lab = rec["label"]
    base_keys = {"registry_ok", "managed", "would_remove"}
    if not (isinstance(lab, dict) and base_keys <= set(lab) <= base_keys | {"active"}
            and isinstance(lab["registry_ok"], bool) and isinstance(lab["managed"], list)
            and isinstance(lab["would_remove"], dict)):
        errs.append("label phải có dạng {registry_ok: bool, managed: list, would_remove: dict[, active: dict]}")
    elif "active" in lab and not (isinstance(lab["active"], dict) and all(
            isinstance(v, list) and set(v) <= {"block", "rate_limit"} for v in lab["active"].values())):
        errs.append("label.active phải là {slot: danh sách con của [block, rate_limit]}")

    # ---- giá trị ----
    if rec["decision"] not in DECISIONS:
        errs.append(f"decision '{rec['decision']}' không thuộc {DECISIONS}")
    codes = rec["reason_codes"]
    if not (isinstance(codes, list) and codes and all(isinstance(c, str) for c in codes)):
        errs.append("reason_codes phải là danh sách chuỗi, không rỗng")
        return errs
    unknown = [c for c in codes if c not in REASON_CODES]
    if unknown:
        errs.append(f"reason_codes chứa mã lạ: {unknown}")
    if rec["primary_reason"] not in REASON_CODES:
        errs.append(f"primary_reason '{rec['primary_reason']}' là mã lạ")
    if errs:
        return errs

    # ---- nhất quán nội dung ----
    d = rec["decision"]
    if d == "ALLOW":
        if codes != ["RC-000"]:
            errs.append("ALLOW phải có reason_codes == ['RC-000']")
        if rec["final_id"] != rec["proposal_id"]:
            errs.append("ALLOW phải giữ nguyên action (final_id == proposal_id)")
        if rec["primary_reason"] != "RC-000":
            errs.append("ALLOW phải có primary_reason = RC-000")
    elif d == "SUBSTITUTE":
        if not set(codes) <= SUBSTITUTE_CODES:
            errs.append("SUBSTITUTE chỉ được dùng mã RC-201 / RC-301")
        if rec["final_id"] == rec["proposal_id"]:
            errs.append("SUBSTITUTE phải đổi action (final_id != proposal_id)")
        if rec["primary_reason"] != codes[0]:
            errs.append("SUBSTITUTE: primary_reason phải là mã đầu tiên")
    else:  # DENY
        if codes[-1] not in DENY_CODES:
            errs.append("DENY: mã cuối cùng phải là mã DENY (RC-101/401/402/901/902/903)")
        if rec["primary_reason"] != codes[-1]:
            errs.append("DENY: primary_reason phải là mã DENY (mã cuối)")
        if safe_default_action_id is not None and rec["final_id"] != safe_default_action_id:
            errs.append(f"DENY phải đưa về action an toàn mặc định (ID {safe_default_action_id})")
    return errs


def validate_file(path: str, safe_default_action_id: Optional[int] = 0,
                  require_reproducibility: bool = False) -> Dict[str, Any]:
    """Đọc file .jsonl, trả về {'lines': n, 'errors': [(dòng, [lỗi...])], 'warnings': [(dòng, "...")]}.

    errors   = sai định dạng hoặc nhất quán (phải sửa).
    warnings = đánh số bất thường (episode_id giảm, step không tăng, trùng): nên xem lại nhưng không phải lỗi,
               vì file log có thể được ghi nối nhiều phiên.
    """
    errors = []
    warnings = []
    last_episode = None
    last_step = {}                     # episode_id -> step lớn nhất đã gặp
    n = 0
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            n += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append((i, [f"không phải JSON hợp lệ: {e.msg}"]))
                continue
            if not isinstance(rec, dict):
                errors.append((i, ["dòng phải là một đối tượng JSON"]))
                continue
            e = validate_record(rec, safe_default_action_id, require_reproducibility)
            if e:
                errors.append((i, e))
                continue
            ep, st = rec.get("episode_id"), rec.get("step")
            if ep is not None:
                if last_episode is not None and ep < last_episode:
                    warnings.append((i, f"episode_id giảm từ {last_episode} xuống {ep}"))
                last_episode = ep
                if st is not None:
                    prev = last_step.get(ep)
                    if prev is not None and st <= prev:
                        warnings.append((i, f"step {st} không lớn hơn step {prev} trước đó trong episode {ep}"))
                    last_step[ep] = st if prev is None else max(prev, st)
    return {"lines": n, "errors": errors, "warnings": warnings}
