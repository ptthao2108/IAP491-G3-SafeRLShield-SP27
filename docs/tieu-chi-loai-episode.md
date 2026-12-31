# Tiêu chí loại episode

Viết trước freeze `freeze-v1`. Ngày freeze theo `docs/newtask.md` mục 1: **31/12, 20:00** (giả định, chưa chốt; mốc báo cáo dời sang 9/1).
Ngày trong `docs/Task.md` mục 2 (29/12, 20:00) đã cũ. Áp dụng cho mọi episode test trên lab, mọi phương án
(PPO có và không shield, static, mock), mọi model.

## 1. Chỉ loại khi có một trong bốn lỗi kỹ thuật

1. **Checker không đọc được snapshot nft**: file snapshot thiếu, rỗng, hoặc `NftParseError` ở bất kỳ bước nào
   (`checker/nft_reader.py`, gồm cả file gzip bị cắt).
2. **Hạ tầng health probe lỗi ở bất kỳ bước nào**: không chạy được phép đo, nên bước đó không có số availability.
   Chỉ tính lỗi của **bộ đo**, không tính lỗi của **web**. Ví dụ (theo `lab/runner.py::read_probe`):
   - `docker exec saferl_prober ...` trả mã lỗi: container `saferl_prober` không chạy, bị dừng, hoặc Docker không phản hồi;
   - tiến trình probe không trả kết quả trong hạn chờ của runner (`probe_success_timeout_ms` + 10 s, `subprocess.TimeoutExpired`);
   - kết quả probe không đọc được (không phải JSON `{"ok", "ms"}`).

   Hiện runner ném lỗi và dừng khi gặp các trường hợp này, nên trong thực tế chúng cũng rơi vào lỗi 3.
3. **Runner thoát bất thường** (exception, timeout, bị kill) và không hoàn tất đủ số bước của episode.
4. **Lượt đo không chạy đúng kịch bản** (*Đổi:* thêm ngày 2026-12-31, `docs/progress.md` #65). Runner ghi `valid: false` trong `summary` khi có một trong:
   - traffic tấn công chạy lỗi (mã thoát khác 0);
   - một host benign không ghi được request nào, hoặc im quá 10 s trong lượt đo (host bị chặn vẫn ghi request lỗi, nên **không** bị loại);
   - rollback cuối episode lỗi, rule còn trên gateway.

Bốn lỗi này làm episode không có số đo, không có kiểm chứng độc lập hoặc không đúng kịch bản, nên không dùng được làm số liệu.

**Không nhầm với lỗi 2: request probe thất bại vì web quá tải hoặc bị chặn là DỮ LIỆU availability, KHÔNG loại.**
Bộ đo vẫn chạy và ghi được kết quả `health_ok = 0` cho bước đó. Ví dụ:
- web trả lời chậm hơn `probe_success_timeout_ms` (4 s) khi HTTP flood làm web bão hòa;
- request `/health` hết thời gian, bị từ chối kết nối, hoặc nhận mã khác 200 (web quá tải, web sập vì tải);
- probe bị rule của gateway chặn (ví dụ action /24 phủ cả `saferl_prober`): đây là thiệt hại cần đo (SPEC §4);
- availability của episode dưới ngưỡng `availability_threshold`.

Cách phân biệt: nếu dòng của bước có `health_ok` (0 hoặc 1) và `health_latency_ms`, thì đó là dữ liệu. Nếu runner không ghi được dòng đó
vì lỗi probe, thì đó là lỗi hạ tầng (lỗi 2).

## 2. KHÔNG được loại vì

- kết quả xấu;
- mitigation thất bại (tấn công không bị chặn);
- shield can thiệp nhiều hay ít;
- `label_mismatches > 0` (nhãn log lệch nhãn suy từ snapshot, xem `checker/label_from_nft.py`): đây là kết quả đo, phải xem từng bước và báo cáo;
- unsafe execution > 0: đây là kết quả đo của RQ1, phải báo cáo;
- health probe thất bại vì web quá tải, web sập vì tải hoặc probe bị chặn, availability thấp (xem phần ngay dưới mục 1);
- cảm tính, hoặc bất kỳ lý do nào ngoài mục 1.

## 3. Thủ tục khi loại

1. Ghi episode bị loại vào `results/` (cùng thư mục với kết quả của lần chạy) và vào nhật ký `docs/progress.md`, gồm:
   mã episode (tag của runner), lý do (một trong bốn lỗi ở mục 1, kèm thông báo lỗi), số bước đã chạy.
2. Chạy lại với **cùng seed** (`scenario_seed`, và `train_seed` của model nếu có). Không đổi seed.
3. Báo số episode bị loại (theo phương án và theo lý do) cùng bảng RQ.

## 4. Thay đổi tài liệu này

Sau freeze chỉ được sửa tài liệu này bằng **bổ sung** (làm rõ cách ghi, thêm ví dụ). Không đổi, thêm hay bớt tiêu chí ở mục 1
và mục 2 giữa chừng.

## 5. Giới hạn

`scripts/check_freeze.py` chỉ kiểm tài liệu này **có mặt** và được git theo dõi, không kiểm nội dung. Việc áp dụng đúng tiêu chí
do người chạy thí nghiệm và người rà kết quả kiểm.
