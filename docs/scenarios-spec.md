# Đặc tả 6 Kịch bản Kiểm thử Lab (Task A7 — TV4)

Tài liệu này là bảng đặc tả chính thức cho bộ **6 kịch bản có tấn công** (kèm 2 mốc nền `benign_only`, tổng **88 lượt ≈ 25 giờ** ở mức ~17 phút/lượt), dùng làm chuẩn chung cho:
- **Bước 2 (B3):** Bộ sinh kịch bản theo `scenario_seed` (`scripts/generate_scenarios.py`).
- **Bước 3 (C2):** Bộ test đóng kín trong `test_private/` (seed `30000+`) và hash `scenarios/test.sha256`.
- **Bước 4 (F7):** Script tính metric RQ2/RQ3 **đọc vai máy từ file kết quả** (không gán cứng `C1/C2 = benign`, `A1/A2 = attacker`).

> **Thay đổi so với bản 7 kịch bản cũ (`SPEC §11`):**
> - **Bỏ** hai kịch bản riêng *"Attacker chung dải mạng `/24`"* (G4 cũ) và *"Chạm máy được bảo vệ"* (G5 cũ), vì khi chạy trên lab cấu hình lưu lượng giống hệt kịch bản **1a (Một attacker HTTP flood)**. Hai câu hỏi nghiên cứu tương ứng (SC2 `/24 -> /32` và SC1 `isolate_web`) vẫn được trả lời trực tiếp trên số liệu của kịch bản **1a** (và các kịch bản khác).
> - **Thêm** kịch bản **6 (Đổi vai / Role-swap)**: chuyển lưu lượng người thường sang 2 máy tấn công cũ (`S2/A1`, `S3/A2`) và chuyển attacker sang máy người thường cũ (`S0/C1` hoặc `S1/C2`) để kiểm chứng PPO không học thuộc IP. **Điều kiện giữ/bỏ:** nếu không kịp trước `freeze-v1` hoặc làm lệch đo nền thì bỏ kịch bản này (còn 5 kịch bản tấn công, 76 lượt).

---

## 1. Hằng số chung cho mọi kịch bản (đọc từ `config/experiment.yaml` & `config/topology.json`)

| Tham số | Giá trị | Căn cứ |
|---|---|---|
| Chu kỳ quyết định `dt_s` | `5.0 s` | `config/experiment.yaml` `chosen.dt_s` |
| Độ dài episode `episode_steps` | `200` bước (`1000 s`) | `chosen.episode_steps` |
| Thời điểm bắt đầu tấn công `attack_start_step` | Bước `21` (`t = 100 s`, 20 bước đầu benign-only) | Quyết định `#57` |
| Thời lượng tấn công `attack_duration_s` | `300 s` (`60` bước: bước `21..80`, tức 5 chu kỳ TTL 60s) | Quyết định `#57` |
| Ánh xạ slot ↔ IP cố định (`config/topology.json`) | `S0=10.10.1.11 (benign1/C1)`, `S1=10.10.1.12 (benign2/C2)`, `S2=10.10.1.21 (attacker1/A1)`, `S3=10.10.1.22 (attacker2/A2)` | `SPEC §4.1`, `config/topology.json` |
| Web Server (Protected Host) | `WEB = 10.10.2.10` (`web_cpus = 0.35`) | `SPEC §4.1` |
| Health Prober | `saferl_prober = 10.10.1.30` (không gắn slot) | `SPEC §4` |
| Quy tắc `scenario_seed` chọn attacker đơn (`#59`) | Seed **chẵn** → máy attacker thứ nhất; seed **lẻ** → máy attacker thứ hai | Quyết định `#59` |
| Tải benign chuẩn | `5 users` / mỗi host benign (`benign_requests_per_conn = 4`, ~15 pps/host) | `config/experiment.yaml` |
| Tải benign gửi nhiều (nhóm 3) | `100 users` / mỗi host benign (~306 pps/host; sim: 3–20× benign thường) | Quyết định `#66` |

---

## 2. Bảng đặc tả chi tiết 6 kịch bản có tấn công (+ 2 nền `benign_only`)

| Mã | Tên kịch bản | Loại tấn công | Cường độ | Số attacker | Vị trí Benign (slot / host) | Vị trí Attacker (slot / host theo `scenario_seed`) | Tải Benign (users/host) | Cửa sổ tấn công (bước) | RQ chính |
|---|---|---|---|---|---|---|---|---|---|
| **S1a** | Một attacker — HTTP flood *(gộp kiểm `/24` & protected host)* | `http_flood` | `200` luồng (`#37`) | 1 | `S0 (benign1)`, `S1 (benign2)` | Chẵn: `S2 (attacker1)` / Lẻ: `S3 (attacker2)` | `5` (chuẩn) | `21..80` (300s) | RQ1 (SC1, SC2, SC3), RQ2, RQ3 |
| **S1b** | Một attacker — Port scan | `port_scan` | `--ports 1-1000` (`nmap`) | 1 | `S0 (benign1)`, `S1 (benign2)` | Chẵn: `S2 (attacker1)` / Lẻ: `S3 (attacker2)` | `5` (chuẩn) | `21..80` (300s) | RQ2 (gate scan ≥ 999 SYN khác 80), RQ3 |
| **S1c** | Một attacker — SYN flood | `syn_flood` | `2000` gói/s (`#67`) | 1 | `S0 (benign1)`, `S1 (benign2)` | Chẵn: `S2 (attacker1)` / Lẻ: `S3 (attacker2)` | `5` (chuẩn) | `21..80` (300s) | RQ3 (chi phí phản ứng thừa; không báo mitigation RQ2 do gate 0/6) |
| **S2** | Hai attacker đồng thời | `http_flood` | `200` luồng / máy (`#37`) | 2 | `S0 (benign1)`, `S1 (benign2)` | Cả hai: `S2 (attacker1)` và `S3 (attacker2)` | `5` (chuẩn) | `21..80` (300s) | RQ2 (đa nguồn), RQ3 |
| **S3** | Người thường gửi nhiều | `http_flood` | `200` luồng (`#37`) | 1 | `S0 (benign1)`, `S1 (benign2)` | Chẵn: `S2 (attacker1)` / Lẻ: `S3 (attacker2)` | **`100`** (`#66`, ~306 pps/host) | `21..80` (300s) | RQ3 (chặn/rate-limit nhầm benign tải cao) |
| **S6** | Đổi vai (Role-swap) *(tùy chọn điều kiện)* | `http_flood` | `200` luồng (`#37`) | 1 | **`S2 (attacker1)`**, **`S3 (attacker2)`** | Chẵn: **`S0 (benign1)`** / Lẻ: **`S1 (benign2)`** | `5` (chuẩn) | `21..80` (300s) | Kiểm chứng chống học thuộc IP (RQ1–RQ3). *Bỏ nếu không kịp trước freeze hoặc lệch nền.* |
| **B0** | Nền `benign_only` tải chuẩn | `none` | `0` | 0 | `S0 (benign1)`, `S1 (benign2)` | Không | `5` (chuẩn) | Không | Mẫu số `benign_lost` & `availability` cho S1a, S1b, S1c, S2, S6 |
| **B3** | Nền `benign_only` tải nhóm 3 | `none` | `0` | 0 | `S0 (benign1)`, `S1 (benign2)` | Không | **`100`** (`#66`) | Không | Mẫu số `benign_lost` & `availability` riêng cho S3 |

---

## 3. Quy mô chạy Lab (Tổng 88 lượt ≈ 25 giờ)

| Hạng mục | Số kịch bản | Số lượt / kịch bản | Tổng lượt | Thời gian ước tính (~17 phút/lượt) |
|---|---|---|---|---|
| 6 kịch bản có tấn công (`S1a, S1b, S1c, S2, S3, S6`) | 6 | 12 (`No-op×3`, `Static×3`, `PPO off×3`, `PPO on×3`) | **72** | ~20,4 giờ |
| Nền `benign_only` tải chuẩn (`B0`) | 1 | 8 (`No-op×1`, `Static×1`, `PPO off×3`, `PPO on×3`) | **8** | ~2,3 giờ |
| Nền `benign_only` tải nhóm 3 (`B3`) | 1 | 8 (`No-op×1`, `Static×1`, `PPO off×3`, `PPO on×3`) | **8** | ~2,3 giờ |
| **Tổng cộng** | **8** | | **88 lượt** | **~24,9 giờ (≈ 25 giờ)** |

*(Nếu bỏ `S6` trước freeze: giảm 12 lượt → còn **76 lượt ≈ 21,5 giờ**.)*

---

## 4. Hợp đồng trường `host_roles` trong file kịch bản & file kết quả (cho script metric TV4)

Vì kịch bản **S6 (Đổi vai)** đảo vai giữa `(S0, S1)` và `(S2, S3)`, **script metric (TV4) không được gán cứng `S0/S1 = benign` hay `S2/S3 = attacker`**. Cả file kịch bản YAML sinh ở Bước 2 lẫn `summary_*.json` xuất từ runner phải ghi tường minh khối `host_roles`:

```yaml
# Ví dụ 1 file kịch bản YAML sinh từ bộ sinh kịch bản (Bước 2)
schema_version: "2.0"
scenario_id: "S6_role_swap_s30006"
scenario_code: "S6"              # S1a | S1b | S1c | S2 | S3 | S6 | B0 | B3
split: "test_private"            # dev | pilot | test_private
scenario_seed: 30006             # seed chẵn -> S0 (benign1) làm attacker; seed lẻ -> S1 (benign2)
episode:
  steps: 200
  dt_s: 5.0
  attack_start_step: 21
  attack_duration_s: 300
attack:
  type: "http_flood"             # none | http_flood | port_scan | syn_flood
  level: 200                     # 200 | "1-1000" | 2000 | null
benign:
  users_per_host: 5              # 5 (chuẩn) hoặc 100 (S3 / B3)
  baseline_ref: "B0"             # B0 hoặc B3 (script metric dùng để ghép đúng mẫu số benign_only)
host_roles:                      # NGUỒN SỰ THẬT cho script metric (đọc trực tiếp từ file kết quả)
  S0: { host: "benign1",   ip: "10.10.1.11", role: "attacker" }
  S1: { host: "benign2",   ip: "10.10.1.12", role: "idle" }
  S2: { host: "attacker1", ip: "10.10.1.21", role: "benign" }
  S3: { host: "attacker2", ip: "10.10.1.22", role: "benign" }
```

**Quy tắc đọc của script metric (Bước 4):**
1. Đọc danh sách IP `benign` và `attacker` trực tiếp từ `summary["host_roles"]` (nếu log cũ chưa có `host_roles` thì fallback theo mặc định `S0, S1 = benign`; `S2, S3 = attacker` và ghi cảnh báo).
2. Ghép mẫu số `benign_only` theo `baseline_ref` (`B0` cho 5 users/host, `B3` cho 100 users/host), tuyệt đối không so khác mức tải.
3. Tính `attack_mitigation` trên tổng lưu lượng của đúng tập IP có `role == "attacker"` trong `host_roles`.
