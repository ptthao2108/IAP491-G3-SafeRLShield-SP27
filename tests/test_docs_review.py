"""Kiểm phần máy kiểm được của docs/review.md: mã không mất, bảng trạng thái đủ, số đếm khớp, đường dẫn tồn tại."""
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REVIEW = os.path.join(ROOT, "docs", "review.md")

OLD_CODES = (
    [f"R{i}" for i in range(1, 7)] + [f"O{i}" for i in range(1, 20)] + [f"Y{i}" for i in range(1, 14)]
    + [f"G{i}" for i in range(1, 14)]
)
NEW_CODES = [f"O{i}" for i in range(20, 29)] + [f"Y{i}" for i in range(14, 23)]
STATUSES = {"Đã sửa", "Một phần", "Còn mở", "Chưa kiểm", "Thuộc `mạnh`"}
HEADING = re.compile(r"^(?:🔴|🟠|🟡) \*\*([ROY]\d+)\.", re.M)
GOOD = re.compile(r"^- \*\*(G\d+)\.\*\*(.*)$", re.M)
PATH_TOKEN = re.compile(r"^[\w./-]+\.(?:py|md|json|yaml|yml|txt|ini|sh)$|^[\w./-]+/$")


@pytest.fixture(scope="module")
def text():
    with open(REVIEW, encoding="utf-8") as f:
        return f.read()


def _status_rows(text):
    m = re.search(r"^## 1\.1 .*?(?=^## )", text, re.M | re.S)
    assert m, "thiếu mục '## 1.1 Trạng thái trên `thảo`'"
    rows = []
    for line in m.group(0).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and re.fullmatch(r"[ROY]\d+", cells[0]):
            rows.append(cells)
    return rows


def test_old_codes_not_lost(text):
    heads = set(HEADING.findall(text)) | set(GOOD.findall(text) and [c for c, _ in GOOD.findall(text)])
    assert [c for c in OLD_CODES if c not in heads] == []


def test_new_codes_have_headings(text):
    heads = set(HEADING.findall(text))
    assert [c for c in NEW_CODES if c not in heads] == []


def test_status_table_covers_each_heading_once(text):
    codes = [r[0] for r in _status_rows(text)]
    assert len(codes) == len(set(codes)), "mã lặp trong bảng trạng thái"
    assert set(codes) == set(HEADING.findall(text))


def test_status_values_known(text):
    bad = [(r[0], r[2]) for r in _status_rows(text) if r[2].split(" (")[0] not in STATUSES]
    assert bad == []


def test_every_status_row_has_evidence(text):
    assert [r[0] for r in _status_rows(text) if len(r) < 4 or len(r[3]) < 10] == []


def test_evidence_paths_exist_on_thao(text):
    missing = []
    for row in _status_rows(text):
        for tok in re.findall(r"`([^`]+)`", row[3]):
            path = re.sub(r":\d+(?:-\d+)?$", "", tok)
            if PATH_TOKEN.match(path) and not os.path.exists(os.path.join(ROOT, path)):
                missing.append((row[0], path))
    assert missing == []


def test_summary_counts_match_headings(text):
    heads = HEADING.findall(text)
    n = {"R": 0, "O": 0, "Y": 0}
    for c in heads:
        n[c[0]] += 1
    old_g = sum(1 for _, rest in GOOD.findall(text) if "không còn đúng SPEC 3.2" not in rest)
    rows = dict(re.findall(r"^\| (🔴|🟠|🟡|🟢) [^|]+\| (\d+) \|$", text, re.M))
    assert (int(rows["🔴"]), int(rows["🟠"]), int(rows["🟡"]), int(rows["🟢"])) == (n["R"], n["O"], n["Y"], old_g)


def test_review_points_at_current_heads(text):
    for needle in ("2026-12-27", "7f06b39", "8b0d212", "9e7a381"):
        assert needle in text, needle
