# Mạnh handoff (TV3): simulator và model 1

Cập nhật: 2026-12-27. Mọi số dưới đây là kết quả **simulation**, **không phải số RQ**, chưa chạy lab.

## 1. Đã làm
| File | Nội dung |
|---|---|
| `contract/observation.py` | Vector `float32` 18 chiều (giữ nguyên) |
| `contract/actions.py` | Catalog `Discrete(22)`, `to_enforce_payload()` |
| `contract/reward.py` | `r = M - 2B - 3A - 0.1R - 10P - V` |
| `sim/env.py` | `SafeRLShieldEnv`, hiệu chỉnh theo `config/experiment.yaml`, không có shield |
| `config/experiment.yaml` | Bản sao từ nhánh `thảo`, không chỉnh sửa |
| `scripts/train_ppo.py`, `scripts/eval_sim.py` | Train và đánh giá |
| `models/model1/` | `model.zip`, `meta.json`, log train, kết quả eval, `SHA256SUMS` |

Observation: `[S0 x4, S1 x4, S2 x4, S3 x4, web x2]`. Mỗi slot gồm `pkt_rate`, `new_conn_rate`, `threshold_events`, `restrict_state`. Web gồm `http_success_rate`, `latency_p95`. Chiều thứ 19 `http_req_rate` chưa triển khai.

## 2. Model 1
- PPO `MlpPolicy`, `train_seed=0`, `scenario_seed` 0-9999, 300.000 bước (SPEC dự kiến khoảng 200.000), không shield.
- `learning_rate=3e-4`, `n_steps=2000`, `batch_size=100`, `n_epochs=10`, `gamma=0.6`, `gae_lambda=0.95`, `ent_coef=0.005`.
- Cấu hình được chọn sau khi thử vài giá trị `gamma`, `ent_coef` và số bước trên seed 10000-10049.
- SHA-256 của `model.zip`: `2b50fa6a95ce35759b3c8b97cf809b370ac403305cd11cf4eb43e4481cd19782`

## 3. Kết quả kiểm lại (seed 20000-20049)
| Phương án | Reward TB | Mitigation | Benign impact |
|---|---|---|---|
| No-op | -68.40 | 0.000 | 0.0773 |
| Luật ngưỡng đơn giản | 43.22 | 0.900 | 0.0063 |
| PPO deterministic | 40.86 | 0.894 | 0.0112 |
| PPO stochastic | 33.63 | 0.886 | 0.0228 |

**Gate pilot (SPEC §10): CHƯA đạt.** PPO hơn no-op nhưng chưa hơn luật ngưỡng.

- Điểm yếu rõ nhất là `benign_heavy`: PPO stochastic -40.3, luật ngưỡng -5.2.
- Unsafe proposal rate: deterministic 0/10.000 quyết định (chưa quan sát được), stochastic 0.001. Thử shield cần mock aggressive hoặc policy stress, báo riêng và ghi rõ không phải PPO.

## 4. Giả định của simulator
- HTTP flood qua rate-limit 150 pps còn 28% request, `p95` 500 ms, `benign_lost` 1,5% (từ `results/baseline/20261225_194049_rate_probe`, nhánh `thảo`).
- Nhiều attacker hoặc mức trung gian: nội suy tuyến tính theo số luồng còn lọt.
- SYN flood: mỗi kết nối 1 gói.
- `benign_heavy`: gấp 3-6 lần benign thường (chưa đo).
- `unblock` chỉ gỡ rule /32, không gỡ rule /24.
- Cách tính M, B, A, R, P, V trong `step()` là đề xuất.

## 5. Chạy lại
```
pip install -r requirements-train.txt
python -m pytest -q
python -m scripts.train_ppo --out models/model1_rerun
python -m scripts.eval_sim --model models/model1/model.zip --seed-start 20000
```
Train vào thư mục khác để không ghi đè model 1.

## 6. Việc còn lại
- Nhóm chốt: có chỉnh tiếp trước freeze hay dùng model 1.
- Xác nhận cách tính reward và các giả định ở mục 4.
- Đối chiếu tên action trong `to_enforce_payload()` với gateway (`unblock`, `isolate` cần kiểm tra).
- Nối shield và `DecisionLogger`, chạy thử model trong lab.
- Model 2, 3: `train_seed` khác, có tag riêng trước lần test đầu.
