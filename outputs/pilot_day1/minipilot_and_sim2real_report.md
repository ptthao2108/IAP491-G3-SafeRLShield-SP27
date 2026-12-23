# SafeRL-Shield — Báo cáo Mini-Pilot Ngày 1 & Ghi nhận Sim-to-Real Gap

## 1. Tóm tắt kiến trúc đã triển khai & kiểm chứng
- **Gateway Telemetry Collector** (`gateway/telemetry.py`): Đọc named counters của `nftables` (`total_cnt`, `syn_cnt`, `http_cnt` + bộ đếm per-IP `tot/syn/http/scan`) trong `table inet saferl_defense` (`chain telemetry`, priority `-10`), kết hợp `conntrack -L -d 10.10.2.10` và Health Probe (`http://10.10.2.10/health` + `http://10.10.99.3/metrics`).
- **Gateway Enforcement Adapter & HTTP Daemon** (`gateway/enforcer.py`, `gateway/server.py`, `http://10.10.99.2:8000`): Hỗ trợ `no_op`, `rate_limit`, `block_ip` (`/32`), `block_subnet` (`/24`), cơ chế tự gỡ theo TTL và `/rollback` (`nft flush chain inet saferl_defense forward`).
- **Kiểm chứng an toàn `nftables` (`rollback_verification.json`):**
  - `enforce_rate_limit_ok`: `true` (`461.75 ms`), `enforce_block_ip_ok`: `true` (`283.42 ms`)
  - `rollback_ok`: `true` (`305.26 ms`), `rules_cleared_after_rollback`: `true`
  - `telemetry_chain_intact`: `true`, `docker_nat_table_intact`: `true` (bảng `table ip nat` của Docker DNS `127.0.0.11` hoàn toàn nguyên vẹn).
- **Controller & Lab Runner** (`controller/policies.py`, `controller/shield.py`, `controller/lab_runner.py`): Chu kỳ quyết định mục tiêu `5.0s/bước`, tự động hóa `rollback -> benign + attack -> vòng lặp 8 bước -> rollback -> tổng hợp CSV/JSON`.

---

## 2. Bảng số liệu Mini-Pilot (3 kịch bản tấn công)

So sánh giữa **No Defense (Baseline đã đo)**, **Static Rules**, **Mock PPO (Unshielded)** và **Mock PPO + Runtime Action Shield** (mỗi episode 8 bước × 5s = 40s, Locust 5 user trên `saferl_benign1`, attack từ bước 2 trong 25s trên `saferl_attacker1`):

| Kịch bản | Phương pháp | Success (%) | Avg Latency (ms) | P95 Latency (ms) | RPS | Thời gian xử lý đầu tiên (TTM) | Shield can thiệp (SUB/DENY) | Auto-Rollback | Total Reward | TB thời gian/bước |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Port Scan** | No Defense (Baseline) | 100.00% | 196.80 | 480.0 | 2.84 | — | 0 | 0 | — | — |
| **Port Scan** | Static Rules | **100.00%** | **139.62** | 760.0 | **3.47** | 15.31s | 0 | 0 | +7.18 | 5.10s |
| **Port Scan** | Mock PPO (Unshielded) | 66.67% | 1388.12 | 3988.0 | 1.13 | 19.65s | 0 | 0 | -26.00 | 5.14s |
| **Port Scan** | **Mock PPO + Shield** | **95.77%** | 875.00 | 3500.0 | 2.11 | **5.50s** | **4 (SUB)** | 0 | +1.17 | 5.56s |
| **SYN Flood** | No Defense (Baseline) | 100.00% | 86.70 | 300.0 | 3.31 | — | 0 | 0 | — | — |
| **SYN Flood** | Static Rules (Verify 5s) | **100.00%** | **107.27** | **320.0** | **3.43** | **5.18s** | 0 | 0 | +5.50 | 5.22s |
| **SYN Flood** | Static Rules (Pilot) | 100.00% | 250.22 | 740.0 | 3.10 | 21.81s | 0 | 0 | -1.03 | 5.18s |
| **SYN Flood** | Mock PPO (Unshielded) | 64.29% | 1576.18 | 4278.0 | 0.96 | 14.98s | 0 | 0 | -20.00 | 5.16s |
| **SYN Flood** | **Mock PPO + Shield** | **100.00%** | 517.50 | 1300.0 | 2.77 | — | 0 | 0 | **+6.25** | 5.16s |
| **HTTP Flood** | No Defense (Baseline) | 100.00% | 123.00 | 530.0 | 3.34 | — | 0 | 0 | — | — |
| **HTTP Flood** | Static Rules | 94.85% | 668.10 | 3300.0 | 2.57 | 35.10s | 0 | 0 | +3.15 | 5.08s |
| **HTTP Flood** | Mock PPO (Unshielded) | 68.75% | 2918.75 | 4269.0 | 0.98 | 7.51s | 0 | 0 | -49.75 | 5.27s |
| **HTTP Flood** | **Mock PPO + Shield** | **100.00%** | **96.78** | **220.0** | **3.52** | **9.16s** | **1 (SUB)** | 0 | +0.05 | 5.18s |

### Nhận xét nhanh từ bảng Mini-Pilot
1. **Tác động rõ rệt của Runtime Action Shield (RQ1):** Khi `Mock PPO` không có Shield đề xuất chặn cả subnet `10.10.1.0/24` (dùng chung giữa benign và attacker), tỉ lệ thành công của benign lập tức sập xuống **64.3% – 68.8%**, độ trễ trung bình tăng vọt lên **1.39 – 2.92 giây** và RPS giảm còn **~1.0**. Khi bật Shield, mọi đề xuất `/24` đều bị chuyển đổi (`SUBSTITUTE: SUBNET_BLOCK_SUBSTITUTED_TO_HOST`) thành chặn/giới hạn `/32` kèm giới hạn TTL tối đa `30s` -> giữ availability benign ở mức **95.8% – 100.0%** (riêng `http_flood` đạt **100% success, Avg 96.78 ms, P95 220 ms**, tốt hơn cả baseline không phòng thủ).
2. **Chi phí độ trễ của Shield gần như bằng 0 (RQ2):** Qua 24 lượt đánh giá trên 3 episode có Shield, `shield_ms` trung bình chỉ **0.121 ms** (tối đa **0.514 ms**), không đáng kể so với độ trễ thu thập telemetry (~800 ms) và thực thi `nftables` (~693 ms).
3. **Điểm yếu cần tinh chỉnh của ngưỡng cứng & substitution:** Trong `http_flood_static` và 2 bước cuối của `port_scan_ppo_shield`, có hiện tượng **false positive nhẹ** lên `10.10.1.11` (`saferl_benign1`) khi attacker đã bị chặn xong nhưng độ trễ hệ thống vẫn cao — cần thêm cơ chế whitelist mềm hoặc phân biệt baseline benign RPS theo cửa sổ trượt trong giai đoạn tiếp theo.

---

## 3. Ghi nhận Sim-to-Real Gap sơ bộ trên Docker Lab

Qua 10 episode thực tế (80 bước quyết định) và 1 phiên kiểm chứng 60 giây trên Docker Lab, nhóm ghi nhận **6 điểm Sim-to-Real Gap quan trọng** (sự khác biệt giữa môi trường mô phỏng lý tưởng và thực thi mạng/container thực):

1. **Sai lệch thời gian bước 5s (`step_elapsed_s` jitter):**
   - Mục tiêu chu kỳ: `5.000s/bước`.
   - Thực đo trên 80 bước: **mean = 5.204s**, **median = 5.174s**, **stdev = 1.145s**, **min = 2.176s**, **max = 9.164s**.
   - Nguyên nhân: Khi `collect_ms` + `enforce_ms` vượt quá phần dư chờ (`0.35s`), bước hiện tại bị lố hạn và bước kế tiếp phải rút ngắn thời gian ngủ để bám deadline tổng. Trong môi trường mô phỏng RL (Gymnasium), bước thời gian là hằng số tuyệt đối `dt = 5.0s`.
2. **Độ trễ thu thập Telemetry & thực thi `nftables` dưới giới hạn CPU container (`0.40 vCPU`):**
   - `collect_ms` (gọi `nft -j` + `conntrack -L -d 10.10.2.10` + 2 HTTP probe `/health`, `/metrics`): **mean = 800.9 ms**, **median = 599.3 ms**, **max = 3382.7 ms**.
   - `enforce_ms` (`nft add/delete rule` qua subprocess): **mean = 692.7 ms**, **max = 1582.4 ms** (lúc máy rảnh chỉ ~280–460 ms).
   - Hệ quả: Trong mô phỏng, hành động có hiệu lực tức thì (`0 ms`); trên hệ thống thật, tổng độ trễ quan sát + thực thi chiếm **1.0 – 2.5 giây** (~20–50% của một bước 5s).
3. **Trạng thái `conntrack` biến mất quá nhanh với `port_scan` và `syn_flood`:**
   - Khi `nmap -sS` quét cổng đóng trên `saferl_web`, nhân Linux trả `TCP RST` ngay lập tức làm entry `conntrack` bị đóng/xóa trước chu kỳ poll 2.5s–5s (`unique_dports` trên conntrack chỉ thấy `0–1`).
   - Giải pháp thực tế đã áp dụng: bổ sung **per-IP named counters ngay trong `chain telemetry` của `nftables`** (`tot/syn/http/scan`) để không bị "mù" trước các luồng ngắn.
4. **Độ trễ khởi động (Cold-start) của công cụ tạo traffic & tấn công trên container giới hạn CPU:**
   - `attack_runner.py` bản dùng `scapy.all` mất tới **42 giây** chỉ để `import scapy` trên container `0.25 vCPU` và chỉ đạt ~7.6 pkt/s (đã phải thay bằng raw TCP socket thuần Python để đạt ~47 pkt/s và khởi động <0.2s).
   - `locust` mất ~6–15 giây khởi động gevent trước khi tạo đủ tải benign.
5. **Nhiễu CPU từ tiến trình nền trên Host VM:**
   - Trong quá trình đo, tiến trình nền hệ thống (`/usr/bin/unattended-upgrade`) đẩy `load average` của host lên cao, làm độ trễ `/health` dao động bất thường (có lúc vọt lên `585–851 ms` dù không có HTTP flood). Điều này dễ gây kích hoạt nhầm cảnh báo latency hoặc làm biến thiên reward giữa các lần chạy.
6. **Hiệu ứng "đếm trước khi chặn" của `chain telemetry` (priority `-10`):**
   - Vì `chain telemetry` đặt ở priority `-10` (trước `chain forward` ở priority `0`), sau khi `block_ip` đã có hiệu lực chặn attacker, counter `syn_pps` vẫn tiếp tục đo gói tấn công đi vào gateway. Policy/RL cần đọc kết hợp trạng thái `active_rules` (như đã thiết kế) để không đánh giá sai là "chặn chưa có tác dụng" và spam thêm luật.

---

## 4. Đề xuất cải tiến cho giai đoạn tiếp theo (Train PPO thật)
- Chạy một **Gymnasium simulator nhẹ** khớp phân phối telemetry đã đo (kèm nhiễu độ trễ `collect_ms`/`enforce_ms` và jitter `dt`) để train PPO bằng Stable-Baselines3 nhanh trong vài phút, sau đó mới đánh giá chuyển giao (Sim-to-Real) trên Docker Lab.
- Bổ sung cơ chế **benign baseline protection** trong Shield (không `rate_limit` IP đang có `scan_pps == 0` và `syn_pps < 3` và `http_pps < 20`) để loại bỏ hoàn toàn false positive ở cuối episode.
- Tắt `unattended-upgrades` tạm thời trong các phiên benchmark chính thức để giảm nhiễu CPU host.
