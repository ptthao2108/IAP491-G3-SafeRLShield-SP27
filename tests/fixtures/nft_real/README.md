# Ruleset nft chụp thật từ gateway lab

Mỗi `<tên>.json` là đầu ra `nft -j list ruleset` (kèm khóa `_chụp` mô tả) lấy từ container `saferl_gateway` sau khi gọi
`/enforce` thật (Docker Desktop, 2026-12-27); `<tên>.expected.json` là kỳ vọng VIẾT TAY từ lệnh đã gửi, không sinh từ parser.
Khác `tests/fixtures/nft/` (viết tay, `minanh`): có đủ bảng nat của Docker, chain hook và counter, nên kiểm được parser trên định dạng thật.
Ghi nhận định dạng thật: comment là `saferl:<action>:<target>:ttl=<n>`; rule có điều kiện `daddr` của web; rate_limit là `limit ... inv=true` rồi `drop`;
rule /24 có `right` dạng `{"prefix": {...}}`; handle tăng dần qua các lần enforce.
