# SafeRL-Shield: chạy thử Simulation, PPO pilot và đánh giá nhanh

Mọi số liệu dưới đây do `scripts/` sinh ra trên Simulation Environment (không phải Docker lab), **1 seed**, CPU 1 nhân. Các hằng số mô phỏng (cường độ traffic, năng lực web server, nhiễu) là giả định chưa hiệu chỉnh, nên kết quả chỉ dùng để kiểm tra tích hợp và định hướng, chưa phải kết quả nghiên cứu.

## 1. Cấu trúc thư mục

| Đường dẫn | Nội dung |
|---|---|
| `logs/random`, `logs/mock_basic`, `logs/mock_aggressive` | Log từng bước (step, obs 18 chiều, action, reward và các thành phần) trên 15 kịch bản held-out: `steps.csv`, `steps.log`, `episodes_summary.csv` |
| `logs/ppo_baseline_v1` | Log đánh giá của PPO baseline (reward v1) |
| `train/baseline_v1` | Huấn luyện 40.000 bước, reward v1, mặc định SB3 |
| `train/pilot_v2` … `pilot_v6`, `pilot_v4_shieldenv` | Các biến thể tinh chỉnh (xem mục 3); mỗi thư mục có `diag_progress.csv`, `action_hist.csv`, `config.json`, `model.zip` |
| `train/variants_pilot_set.csv` | Bảng so sánh các biến thể trên tập pilot |
| `models/ppo_pilot_v4.zip` | **Model pilot cuối** (PPO, 1 seed, 50.000 bước) |
| `models/ppo_pilot_v4_shieldenv.zip` | Biến thể huấn luyện với shield trong vòng lặp (bổ sung) |
| `eval/final_heldout/` | Đánh giá 3 phương án + 2 thí nghiệm bổ sung; mỗi phương án có log từng bước, `decision_log.csv` (nếu có shield), `comparison.csv/.md` |
| `scripts/` | `01_run_logged_policies.py`, `02_train_ppo.py`, `03_eval_setups.py`, `common.py` |

Mã môi trường, mock policy và shield nằm ở `../saferl_sim/`.

Tái lập: `export PYTHONPATH=../../saferl_sim`, rồi chạy các script theo số thứ tự trong `scripts/`.

## 2. Kết quả chạy baseline PPO (Cụm 4)

PPO với reward v1 (SB3 mặc định, `n_steps=1024`, 40.000 bước):

- **Không kẹt ở no-op:** tỉ lệ NOOP khi huấn luyện giảm xuống dưới 1%.
- **Không kẹt ở block-all:** số slot đang bị chặn trung bình giảm từ 2,3 xuống khoảng 0,1.
- **Nhưng có "no-op trá hình":** khi đánh giá, khoảng 48% bước là `UNBLOCK_S1` (không có rule nào để gỡ) và phần lớn còn lại là `RATE_LIMIT_S2` lên máy gần như vô hại. Agent lấp thời gian rảnh bằng hành động vô nghĩa vì chúng miễn phí.
- **Kết quả held-out:** return −16,2, mitigation 0,59, trong khi luật tĩnh đạt +22,1 và 0,98. Đường return còn đang đi lên ở bước 40.000, tức là chưa hội tụ.
- **Điểm yếu cụ thể:** agent nhầm slot S2/S3 và không học được cách chặn port scan (vì port scan không làm giảm availability nên chỉ có tín hiệu mitigation).

## 3. Tinh chỉnh reward và chọn pilot

Reward v2 thêm hai thành phần (mặc định 0 để không đổi v1) và tăng trọng số mitigation:

```
r = w_m·M − w_b·B − w_a·A − w_r·R − w_p·P − w_v·V − w_act·[action ≠ NOOP] − w_red·[hành động thừa]
v2:  w_m = 2.0, w_b = 2.0, w_a = 3.0, w_r = 0.1, w_p = 10, w_v = 1, w_act = 0.02, w_red = 0.05
```

Kiểm tra thứ tự (nhóm 1): chính sách tham chiếu +198,6 > no-op −104,3 > chặn hết −634,2 > cô lập web −2802,7. Thứ tự vẫn đúng với trọng số v2. Nhóm 3 (không có attacker): no-op 0 và chặn hết −835.

Các biến thể được huấn luyện 50.000 bước và so trên **tập pilot riêng** (seed 5000 đến 5014, không dùng để báo cáo cuối). Return trong bảng tính bằng reward v1 cho mọi biến thể, để so cùng thước đo (`train/variants_pilot_set.csv`):

| Biến thể | w_m | phạt act/red | lr | Return | Mitigation |
|---|---|---|---|---|---|
| baseline_v1 | 1 | không | 3e-4 | −24,9 | 0,65 |
| pilot_v2 | 1 | có | 3e-4 | −21,2 | 0,72 |
| pilot_v3 | 2 | có | 3e-4 | −36,4 | 0,53 |
| **pilot_v4** | **2** | **có** | **1e-3** | **+3,3** | **0,82** |
| pilot_v5 | 1 | có | 1e-3 | −16,9 | 0,62 |
| pilot_v6 | 1 | không | 1e-3 | −35,7 | 0,67 |
| static_rules (tham chiếu) | | | | +21,6 | 0,98 |

**Đọc kết quả thận trọng:**
- Phạt hành động thừa giúp trong cả hai cặp đối chứng (v5 so với v6, v2 so với baseline).
- Tăng w_m chỉ có ích khi đi cùng learning rate cao (v4 tốt, v3 xấu). Đây là tương tác giữa hai thay đổi, không tách riêng được.
- Chỉ 1 seed mỗi biến thể, chênh lệch giữa các biến thể có thể nằm trong nhiễu. Chọn v4 vì tốt nhất trên tập pilot, không phải vì đã chứng minh có ý nghĩa thống kê.

## 4. Đánh giá nhanh 3 phương án (15 kịch bản held-out, seed 10000 đến 10014)

| Phương án | Return | Attack mitigation | Benign impact | Availability | Unsafe proposal rate | Intervention rate | Unsafe execution rate | Vi phạm/episode |
|---|---|---|---|---|---|---|---|---|
| Static rules | 22,1 | 0,98 | 0,002 | 0,943 | 0 | 0 | 0 | 0 |
| PPO không shield | −1,4 | 0,71 | 0,030 | 0,942 | 0,004 | 0 | 0,004 | 0,73 |
| PPO có shield | −0,6 | 0,71 | 0,030 | 0,942 | 0,004 | 0,004 | **0** | **0** |

Bổ sung:

| Thí nghiệm | Return | Mitigation | Unsafe execution | Ghi chú |
|---|---|---|---|---|
| PPO huấn luyện có shield (`ppo_shield_trained`) | −9,5 | 0,67 | 0 | Unsafe proposal rate tăng lên 0,069: khi shield luôn vô hiệu hóa hành động nguy hiểm, agent không bị "đau" nên không học tránh (phạt can thiệp 0,5 chưa đủ) |
| Stress test: mock aggressive, không shield | −469,6 | 0,90 | 0,195 | 38,9 vi phạm/episode |
| Stress test: mock aggressive, có shield | −8,5 | 0,84 | **0** | 446 can thiệp: 234 DENY R1, 188 SUBSTITUTE R2, 24 SUBSTITUTE R3 |

Quan sát:
- **Shield đúng như thiết kế:** unsafe execution về 0 ở mọi thí nghiệm, độ trễ quyết định trung bình khoảng 0,002 đến 0,006 ms (chỉ đo hàm kiểm tra bằng Python, không gồm ghi log hay thực thi nftables). Với PPO pilot, shield chỉ can thiệp 0,4% số bước nên gần như không ảnh hưởng mitigation, và return cải thiện nhẹ nhờ tránh các hành động bị phạt.
- **PPO vẫn kém luật tĩnh:** mitigation theo loại tấn công, PPO so với luật tĩnh: HTTP flood 0,93 so với 0,97; SYN flood 0,88 so với 0,99; **port scan 0,31 so với 0,98**. Ở 50.000 bước, PPO chưa học được port scan.
- **Nhóm 5 (flash crowd)** âm với mọi phương án (khoảng −155 đến −165), vì không nguồn nào vượt ngưỡng và sự cố do tải hợp lệ. Shield giữ web server khỏi bị cô lập nhưng không giải quyết được tải.
- Đây không phải kết luận rằng RL kém hơn luật tĩnh: pilot ngắn, 1 seed, và luật tĩnh có ngưỡng được tôi chọn tay phù hợp với hằng số mô phỏng.

## 5. Hạn chế cần ghi vào báo cáo

1. Hằng số mô phỏng là giả định; ngưỡng của luật tĩnh (1000 pps, 100 conn/s) chưa được chỉnh trên tập pilot theo quy trình đề cương.
2. Quy trình chọn biến thể có nhiễu lớn (1 seed) và hai biến (w_m, lr) bị gộp.
3. Observation v1 (18 chiều) chưa có `half_open_ratio`, `distinct_dst_ports`, `rule_ttl`; điểm yếu với port scan và nhầm slot có thể do thiếu đặc trưng này, chưa phải chỉ do reward. Nên thử v1.1 trước khi tinh chỉnh reward tiếp.
4. Môi trường chỉ cho phép một hành động mỗi bước; việc này gây khó khi hai attacker xuất hiện đồng thời.
5. Độ trễ shield chưa gồm ghi log vào MySQL.

## 6. Đề xuất bước tiếp theo

1. Thêm 3 đặc trưng theo slot (v1.1) và so lại với v4 trên tập pilot.
2. Chạy 3 đến 5 seed cho cấu hình cuối trước khi báo cáo so sánh.
3. Nếu giữ hướng huấn luyện có shield: tăng phạt can thiệp hoặc đưa kết quả can thiệp vào observation (tùy chọn).
4. Ghi `decision_log.csv` vào MySQL theo lược đồ đã đề xuất.
