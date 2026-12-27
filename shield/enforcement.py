"""Giả lập tầng Enforcement (gateway nftables) để test và demo.

Trong hệ thống thật, lớp này gọi nftables và trả về action ID THỰC SỰ đã được áp dụng
(`executed_id`), đọc từ trạng thái nft hoặc log của adapter. Ở đây mặc định executed_id = final_id,
và có thể chèn lỗi (`fault`) để mô phỏng việc gateway áp dụng khác với action đã duyệt.
"""
from __future__ import annotations

from typing import Callable, Optional

from .models import RuleLabel


def is_managed_comment(comment: Optional[str], tag: str) -> bool:
    """Rule có thuộc quyền quản lý của agent/hệ thống không.

    `tag` lấy từ `managed_rule_tag` trong policy (một TIỀN TỐ, ví dụ "saferl:").
    Quy tắc này phải được enforcement dùng khi dựng `RuleLabel.managed`. Shield và checker
    KHÔNG tự suy managed từ policy; chỉ đọc danh sách do snapshot_label cung cấp.
    """
    return bool(tag) and isinstance(comment, str) and comment.startswith(tag)


class MockEnforcement:
    def __init__(self, fault: Optional[Callable[[int], int]] = None, label: Optional[RuleLabel] = None):
        self.fault = fault
        # Mock mặc định: registry đọc được, chưa có rule nào (unblock -> NO_RULE -> ALLOW; không có lệnh lặp).
        self.label = label if label is not None else RuleLabel(registry_ok=True, active={})
        self.applied = []          # lịch sử các executed_id

    def apply(self, final_id: int) -> int:
        executed_id = self.fault(final_id) if self.fault else final_id
        self.applied.append(executed_id)
        return executed_id

    def snapshot_label(self) -> RuleLabel:
        """Ảnh chụp trạng thái rule (SC4). Hệ thống thật: đọc nftables, gắn thẻ managed, tính would_remove."""
        return self.label
