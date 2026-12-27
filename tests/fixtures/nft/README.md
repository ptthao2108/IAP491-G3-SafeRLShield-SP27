# Fixture ruleset nftables (viết tay)

Mỗi ca gồm `<tên>.json` và `<tên>.expected.json`. Cả hai được **viết tay** và commit vào git. Không sinh
từ code của `shield/` hay `checker/`, để tránh kiểm vòng tròn. Kỳ vọng được viết TRƯỚC khi chạy checker;
nếu checker cho kết quả khác thì báo nhóm, không sửa kỳ vọng cho khớp.

- `<tên>.json` là **một ruleset** (đối tượng có khóa `nftables`, định dạng `nft -j list ruleset`), hoặc
  **một danh sách snapshot** `[{"t", "episode_id", "step", "ruleset"}]` (định dạng trong `checker/nft_reader.py`).
- `<tên>.expected.json` có thể có các mục sau:
  - `parse`: kết quả `parse_ruleset`. Rule managed là rule có comment bắt đầu bằng `managed_rule_tag` (`saferl:`).
  - `rule_age`: kết quả `IndependentChecker.rule_age_report` (dung sai 0). Nếu file là một ruleset thì test bọc
    thành một snapshot `{"t": 0, "episode_id": 1}`.
  - `sc4`: nhãn mà enforcement phải báo cho ruleset đó (viết tay) và `sc4_state` kỳ vọng cho các ID unblock.
  - `error`: tên ngoại lệ phải ném ra (`NftParseError`).

IP lấy từ `config/topology.json` (S0 10.10.1.11, S1 10.10.1.12, S2 10.10.1.21, S3 10.10.1.22). Topology này
chưa được xác nhận với docker-compose. Định dạng chưa được kiểm với `nft -j` thật trên lab.
