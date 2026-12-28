# Note cho TV3: mitigation trong lab bị hở ở đâu, sim cần mô phỏng gì

Người viết: Thảo (TV1), 2026-12-25. Dành cho TV3 (hiệu chỉnh sim theo `config/experiment.yaml`, train PPO). Số liệu là thăm dò, chưa dùng làm số RQ (SPEC §14).

## 1. Tóm tắt

Khi đo rate-limit trên lab với HTTP flood 200 luồng, mitigation chỉ đạt khoảng 0,72 ở rate 150 (theo SPEC §12). Phần lọt đến từ **cấu trúc thời gian của vòng điều khiển**, không từ mức rate. Hai đoạn hở lặp lại giống hệt ở cả 3 lượt đo:

| Đoạn hở | Phần lọt so với tải No-op | Nguyên nhân |
|---|---|---|
| Sau lệnh đầu (2 bước) | 0,080 / 0,079 / 0,080 | Rule chỉ lên sau khi policy thấy tấn công |
| Sau khi rule hết TTL (2 bước) | 0,058 / 0,059 / 0,057 | Rule tự hết hạn, policy chỉ đặt lại khi thấy pps cao lần nữa |

Hai đoạn này chỉ do policy thăm dò (`RateLimitProbePolicy`), không phải PPO, và trong lúc đo không có shield. Sim cần có cấu trúc này thì PPO mới học đúng.

## 2. Diễn biến một episode (rate 150, TTL 30, lượt r1)

Số của attacker1, đơn vị gói/s. "Sau drop" là cột `attacker1_post_tot_pps`.

| Bước | Có rule? | Sau drop | Ghi chú |
|---|---|---|---|
| 0–1 | không | 0 | chưa tấn công |
| 2 | không | 1846 | tấn công bắt đầu, policy ra lệnh `rate_limit` |
| 3 | có | 651 | rule đã lên mà vẫn lọt |
| 4–8 | có | ≈150 | ổn định đúng bằng rate |
| 9 | hết hạn | 1229 | rule hết TTL, policy đặt lại |
| 10 | có | 650 | lọt như bước 3 |
| 11–15 | có | ≈150 | ổn định |

Với No-op, attacker1 giữ khoảng 1850–2090 pps suốt cửa sổ. Tổng sau drop của cửa sổ tấn công, trung bình 3 lượt No-op, là 27329 gói/s cộng dồn qua các bước.

Nguồn: `results/baseline/20261225_194049_rate_probe/episode_D_http_flood_200_rate_limit_probe_rl150_r{1,2,3}.csv`.

## 3. Hai hiện tượng sim cần có

1. **Phản ứng chậm một chu kỳ.** Policy chỉ thấy tấn công sau khi hết bước đang đo, rồi mới ra lệnh. Bước thấy tấn công đầu tiên (bước 2) lọt hết. Hạ ngưỡng kích hoạt (200 pps) không rút ngắn được, vì policy đã ra lệnh ngay ở bước đầu thấy tấn công. Bước kế (3) vẫn lọt khoảng 650 pps dù rule đã lên.
2. **Rule tự hết hạn, không gia hạn.** Policy thăm dò không gửi lại lệnh khi rule còn sống (`probe_already_limited`). Rule hết TTL thì lại lọt thêm 2 bước. Với tấn công kéo dài, đoạn hở này lặp lại mỗi chu kỳ TTL.

Hai hiện tượng này không đổi theo mức rate. TTL 60 so với TTL 30 chỉ hơn khoảng 0,013 (mitigation theo request 0,720 so với 0,707, n=3 mỗi mức; `results/baseline/20261225_211959_ttl_test/`). Lý do là cửa sổ chỉ 14 bước nên đoạn hở thứ hai rơi sát cuối cửa sổ.

## 4. Chưa giải thích được

- **Vì sao bước sau lệnh vẫn lọt ~650 pps.** Giả thuyết: counter của bước trước được đọc sớm trong lúc thu telemetry (bước flood chưa bị chặn có `collect_ms` khoảng 1,1–1,2s, các bước khác từ 38ms đến 208ms), nên phần delta của bước kế gồm cả đoạn trước khi rule lên. Phép tính thử cho 557 trong khi đo ra 651, chưa khớp. Cần đo thời điểm đọc counter mới kết luận. Nếu giả thuyết này đúng thì đây là độ trễ của lab, không phải của policy.
- **Tải attacker tụt khi có rule.** Trước drop, attacker1 từ ~1900 xuống khoảng 625–790 pps (bước 4–8, 11–15). Giả thuyết attacker đóng vòng, chưa kiểm. Điều này ảnh hưởng đến việc sim nên coi tải tấn công là cố định hay phụ thuộc rule.

## 5. Điểm cần TV3 xem

1. **Gia hạn và SC3.** Enforcement thực thi đúng lệnh: lặp cùng loại thì thay rule và tính lại timeout từ lúc lệnh đến (SPEC §6). Muốn xóa khoảng hở thứ hai thì policy phải gia hạn trước khi hết TTL. Nhưng shield sẽ DENY lệnh lặp bằng SC3 (RC-302, SC3 tối đa 60s, #3 chưa chốt). PPO train **không có shield**, nên có thể học gia hạn tự do rồi gặp DENY khi đánh giá có shield. Cần xem reward (`rule`=0,1, `viol`=1, `prot`=10) có phạt đúng hay không.
2. **TTL là biến chính, không chỉ rate.** Trong lab, TTL quyết định khoảng hở thứ hai. Cần xem catalog hiện tại cho PPO chọn TTL hay cố định.
3. **Thời lượng tấn công chưa chốt.** SPEC §5 ghi episode 200 bước (1000s) nhưng không ghi tấn công chiếm đoạn nào. Các số trên đo ở cửa sổ ngắn (episode 24 bước, tấn công 70s do session đợt đo tự đặt trong `scripts/threshold_sweep.py`). Cửa sổ dài thì đoạn hở thứ hai lặp nhiều lần, nên kết luận về TTL sẽ thay đổi.
4. **Cái giá phía benign của rate-limit.** Áp rate_limit nhầm lên benign1 ở 50–500 pps không làm mất request hay tăng độ trễ đo được (15 mẫu, `benign_lost_share` từ −1,5% đến 4,9%; p95 4,25–5,36ms; benign1 bình thường ~14–16 pps). Chưa đo dưới 50 pps. Nguồn: `config/experiment.yaml`, mục `rate_limit_pps`.

## 6. Số đo liên quan

Mitigation theo SPEC §12 (đếm request attacker từ web access log, so với No-op cùng seed, n=3 mỗi mức):

| Rate (pps) | 50 | 100 | 150 | 300 | 500 |
|---|---|---|---|---|---|
| Theo request | 0,780 | 0,748 | 0,717 | 0,621 | 0,532 |

Nguồn: `results/baseline/20261225_194049_rate_probe/`. Mức rate càng thấp thì mitigation càng cao. Chưa có ngưỡng "đạt" chốt: 0,80 là giá trị tạm của session đợt đo, không có nguồn, và không mức nào đạt.

## 7. Giới hạn của số liệu

- Chỉ có policy thăm dò (`RateLimitProbePolicy`), không phải PPO, chạy không qua shield (`--shield` hiện đã nối vào runner, nhưng các số ở đây đo bằng policy thăm dò không qua shield).
- Một máy (Docker Desktop trên WSL2, môi trường "A cũ" lúc đo; từ 2026-12-27 SPEC §4 ghi môi trường này, không còn là VM Linux riêng).
- Các số phân rã (0,080 và 0,058) chỉ tính cho attacker1, từ 3 lượt rate 150.
- Đây là số thăm dò, chưa dùng làm số RQ (SPEC §14).
