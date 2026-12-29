# Mạnh handoff (TV3): simulator và 3 model

Cập nhật: 2026-12-29. Mọi số dưới đây là kết quả **simulation**, **không phải số RQ**, chưa chạy lab.

## 1. Đã bàn giao
| File | Nội dung |
|---|---|
| `contract/observation.py` | Vector `float32` 18 chiều (giữ nguyên) |
| `contract/actions.py` | Catalog `Discrete(22)`, `to_enforce_payload()` |
| `contract/reward.py` | `r = M - 2B - 3A - 0.1R - 10P - V` |
| `sim/env.py` | `SafeRLShieldEnv`, hiệu chỉnh theo `config/experiment.yaml`, không có shield |
| `config/experiment.yaml` | Bản sao từ nhánh `thảo` @ `01bae2f` (đo nền A mới), không chỉnh sửa |
| `docs/pipeline.md` | Flowchart Mermaid theo SPEC §3, §4.0 |
| `scripts/train_ppo.py`, `scripts/eval_sim.py` | Train và đánh giá |
| `models/model1/`, `model2/`, `model3/` | `model.zip`, `meta.json`, log train (`train.log`, `progress.csv`, `train.monitor.csv`), kết quả eval, `SHA256SUMS` |

Observation: `[S0 x4, S1 x4, S2 x4, S3 x4, web x2]`. Mỗi slot gồm `pkt_rate`, `new_conn_rate`, `threshold_events`, `restrict_state`. Web gồm `http_success_rate`, `latency_p95`. Chiều thứ 19 `http_req_rate` chưa triển khai.

## 2. Ba model
- PPO `MlpPolicy`, `train_seed` 0, 1, 2 cho model 1, 2, 3; `scenario_seed` 0-9999; 200.000 bước mỗi model; không shield.
- `learning_rate=3e-4`, `n_steps=2000`, `batch_size=100`, `n_epochs=10`, `gamma=0.6`, `gae_lambda=0.95`, `ent_coef=0.005`.
- `gamma`, `ent_coef` được chọn trên config cũ (đo nền 25/12), không chọn lại cho config mới.
- **Model 1 cũ (27/12) bị thay thế** vì `experiment.yaml` đã đổi (port scan khoảng 930 SYN/s, đợt tấn công 300s).

SHA-256 của `model.zip`:
- model1: `0985a48296f77ecfac801a432ff5ae22a453b63b40a5117c0028620a240eff9a`
- model2: `c2ba790dc1acaadba62a5626323c024368cd41542cf3309c620278b96db17b87`
- model3: `31ff704dc06a914897df164fd8a4a89d2d9df3cd32334d851c1da2a3055c0ceb`

## 3. Kết quả sim (seed 20000-20049), không phải số RQ
| Phương án | Reward TB | Mitigation | Benign impact | Unsafe proposal |
|---|---|---|---|---|
| No-op | -125.96 | 0.000 | 0.1433 | 0.0000 |
| Luật ngưỡng đơn giản | 103.38 | 0.977 | 0.0038 | 0.0000 |
| Model 1 deterministic | 103.39 | 0.976 | 0.0038 | 0.0000 |
| Model 1 stochastic | 101.75 | 0.976 | 0.0052 | 0.0005 |
| Model 2 deterministic | 103.38 | 0.976 | 0.0038 | 0.0000 |
| Model 2 stochastic | 102.57 | 0.975 | 0.0047 | 0.0001 |
| Model 3 deterministic | 103.39 | 0.976 | 0.0038 | 0.0000 |
| Model 3 stochastic | 100.10 | 0.976 | 0.0068 | 0.0017 |

**Gate pilot (SPEC §10):** ba model hơn no-op nhưng chỉ **ngang** luật ngưỡng (deterministic), nên chưa đạt điều kiện "hơn". Cả ba bản deterministic chưa đề xuất action vi phạm nào trong 10.000 quyết định: thử shield cần mock aggressive hoặc policy stress, báo riêng.

## 4. Giả định của simulator
- HTTP flood qua rate-limit 150 pps còn 28% request, `p95` 500 ms, `benign_lost` 1,5% (từ `results/baseline/20261225_194049_rate_probe`, nhánh `thảo`).
- Nhiều attacker hoặc mức trung gian: nội suy tuyến tính theo số luồng còn lọt.
- SYN flood: mỗi kết nối 1 gói.
- `benign_heavy`: gấp 3-6 lần benign thường (chưa đo).
- Thời điểm tấn công khi train là ngẫu nhiên, không cố định ở bước 21 như kịch bản test (`attack_start_step`).
- Số đo rate-limit lấy ở môi trường đo cũ, chưa đối chiếu lại đầy đủ ở môi trường mới.
- `unblock` chỉ gỡ rule /32, không gỡ rule /24.
- Cách tính M, B, A, R, P, V trong `step()` là đề xuất, nhóm chưa chốt.

## 5. Chạy lại
```
pip install -r requirements-train.txt
python -m pytest -q
python -m scripts.train_ppo --out models/model1_rerun --train-seed 0
python -m scripts.eval_sim --model models/model1/model.zip --seed-start 20000
```
Train vào thư mục khác để không ghi đè model 1.

## 6. Việc còn lại
- Đưa 3 model vào trước tag `freeze-v1` (29/12, 20:00). Model nào vào sau phải có tag riêng.
- Sau freeze không đổi config, shield, checker.
- Xác nhận cách tính reward và các giả định ở mục 4.
- Đối chiếu tên action trong `to_enforce_payload()` với gateway; nối runner lab và chạy thử model.
