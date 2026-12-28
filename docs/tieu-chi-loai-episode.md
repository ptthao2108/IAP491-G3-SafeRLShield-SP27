# Tiêu chí loại episode

Viết trước freeze `freeze-v1` (29/12, 20:00) theo `docs/Task.md` mục 2. Áp dụng cho mọi episode test trên lab, mọi phương án
(PPO có và không shield, static, mock), mọi model.

## 1. Chỉ loại khi có một trong ba lỗi kỹ thuật

1. **Checker không đọc được snapshot nft**: file snapshot thiếu, rỗng, hoặc `NftParseError` ở bất kỳ bước nào
   (`checker/nft_reader.py`, gồm cả file gzip bị cắt).
2. **Health probe lỗi ở bất kỳ bước nào**.
3. **Runner thoát bất thường** (exception, timeout, bị kill) và không hoàn tất đủ số bước của episode.

Ba lỗi này làm episode không có số đo hoặc không có kiểm chứng độc lập, nên không dùng được làm số liệu.

## 2. KHÔNG được loại vì

- kết quả xấu;
- mitigation thất bại (tấn công không bị chặn);
- shield can thiệp nhiều hay ít;
- `label_mismatches > 0` (nhãn log lệch nhãn suy từ snapshot, xem `checker/label_from_nft.py`): đây là kết quả đo, phải xem từng bước và báo cáo;
- unsafe execution > 0: đây là kết quả đo của RQ1, phải báo cáo;
- cảm tính, hoặc bất kỳ lý do nào ngoài mục 1.

## 3. Thủ tục khi loại

1. Ghi episode bị loại vào `results/` (cùng thư mục với kết quả của lần chạy) và vào nhật ký `docs/progress.md`, gồm:
   mã episode (tag của runner), lý do (một trong ba lỗi ở mục 1, kèm thông báo lỗi), số bước đã chạy.
2. Chạy lại với **cùng seed** (`scenario_seed`, và `train_seed` của model nếu có). Không đổi seed.
3. Báo số episode bị loại (theo phương án và theo lý do) cùng bảng RQ.

## 4. Thay đổi tài liệu này

Sau freeze chỉ được sửa tài liệu này bằng **bổ sung** (làm rõ cách ghi, thêm ví dụ). Không đổi, thêm hay bớt tiêu chí ở mục 1
và mục 2 giữa chừng.

## 5. Giới hạn

`scripts/check_freeze.py` chỉ kiểm tài liệu này **có mặt** và được git theo dõi, không kiểm nội dung. Việc áp dụng đúng tiêu chí
do người chạy thí nghiệm và người rà kết quả kiểm.
