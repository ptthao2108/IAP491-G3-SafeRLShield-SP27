# Fixture ruleset nftables (viết tay)

Mỗi ca gồm `<tên>.json` và `<tên>.expected.json`. Cả hai được **viết tay** và commit vào git. Không sinh
từ code của `shield/` hay `checker/`, để tránh kiểm vòng tròn. Kỳ vọng được viết TRƯỚC khi chạy checker;
nếu checker cho kết quả khác thì báo nhóm, không sửa kỳ vọng cho khớp.

- `<tên>.json` là **một ruleset** (đối tượng có khóa `nftables`, định dạng `nft -j list ruleset`), hoặc
  **một danh sách snapshot** `[{"t", "episode_id", "step", "ruleset"}]` (định dạng trong `checker/nft_reader.py`).
- `<tên>.expected.json` có thể có các mục sau:
  - `parse`: kết quả `parse_rules` (parser nghiêm). `key` dạng `<family> <table>/<chain>#<handle>`, `sources` dạng
    `/32` như bản chụp thật. Rule managed là rule có comment bắt đầu bằng `managed_rule_tag` (`saferl:`).
  - `rule_age`: kết quả `IndependentChecker.rule_age_report`. Dung sai truyền tường minh: khóa `tolerance_s` trong
    mục này, không có thì 0 (các ca viết trước khi có dung sai 1,5s của SPEC §9.1). Hai ca `tolerance_block_*` dùng 1,5s.
    Nếu file là một ruleset thì test bọc thành một snapshot `{"t": 0, "episode_id": 1}`.
  - `sc4`: nhãn mà enforcement phải báo cho ruleset đó (viết tay) và `sc4_state` kỳ vọng cho các ID unblock.
  - `error`: tên ngoại lệ phải ném ra (`NftParseError`); lý do mong đợi viết tay trong `BROKEN_REASON` của test.

15 ca: 11 hợp lệ, 4 `broken_*`. IP lấy từ `config/topology.json` (S0 10.10.1.11, S1 10.10.1.12, S2 10.10.1.21,
S3 10.10.1.22). Rule managed nằm trong table `inet saferl_defense`, chain `forward` (hook forward), và mỗi ruleset khai
báo table và chain đó như bản chụp thật ở `tests/fixtures/nft_real/` (2026-12-27: đổi tên table từ `saferl`, thêm khai
báo chain, đổi định dạng `key`/`sources`; kết quả kỳ vọng không đổi). Rule viết tay không có điều kiện `daddr` của web
như rule thật; checker không dùng `daddr` khi đã có `saddr`.
