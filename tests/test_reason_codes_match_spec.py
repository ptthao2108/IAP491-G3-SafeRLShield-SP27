"""Tên và quyết định mặc định của reason code trong code phải đúng bảng SPEC §7.2."""
import re
from pathlib import Path

from shield.reason_codes import REASON_CODES

SPEC = Path(__file__).resolve().parent.parent / "docs" / "SPEC.md"


def _spec_rows():
    rows = {}
    for line in SPEC.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\|\s*(RC-\d{3})\s*\|\s*([A-Z_]+)\b[^|]*\|\s*(ALLOW|DENY|SUBSTITUTE)\s*\|", line)
        if m:
            rows[m.group(1)] = (m.group(2), m.group(3))
    return rows


def test_spec_table_was_found():
    assert len(_spec_rows()) == 10


def test_every_reason_code_has_the_name_and_decision_of_spec_section_7_2():
    code = {c: (name, decision) for c, (name, decision, _sc) in REASON_CODES.items()}
    assert code == _spec_rows()
