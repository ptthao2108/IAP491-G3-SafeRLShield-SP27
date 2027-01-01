# Held-out sim (#63) và benign gửi nhiều (#66)

Chỉ là **sim**, một `train_seed` cho model held-out, **không phải số RQ**. Danh sách tổ hợp là tạm, đổi khi TV4 có bảng 7 kịch bản.

## Kết quả chính: model held-out (train_seed 0, giấu 30 tổ hợp)
| Tập | Số tổ hợp | mean_episode_reward [CI 95%] | mitigation | benign_impact |
|---|---|---|---|---|
| Tấn công đã học | 60 | 52.72 [51.61; 53.82] | 0.9518 | 0.0008 |
| Tấn công đã giấu | 30 | 51.52 [49.10; 53.65] | 0.9295 | 0.0007 |

Khoảng cách reward (đã học − đã giấu): **1.20**.

| Loại:mức | Reward đã học | Reward đã giấu | Khoảng cách | Mitigation học / giấu |
|---|---|---|---|---|
| http_flood:200 | 49.18 | 47.97 | 1.21 | 0.932 / 0.889 |
| port_scan:0 | 51.99 | 54.58 | -2.59 | 0.928 / 0.978 |
| syn_flood:1000000 | 55.28 | 54.27 | 1.02 | 0.982 / 0.977 |
| syn_flood:2000 | 53.79 | 53.51 | 0.28 | 0.961 / 0.956 |
| syn_flood:500 | 53.38 | 47.28 | 6.10 | 0.956 / 0.848 |

Báo riêng, không gộp: benign-only -1.80; gửi nhiều -1.80; gửi nhiều kèm HTTP flood 49.34.

## Chặn hoặc rate-limit nhầm máy benign khi gửi nhiều
Giá trị: tỉ lệ episode có ít nhất một lệnh block/rate_limit trúng benign (trong ngoặc: tỉ lệ bước-máy đang bị rule).

| Policy | 3-20 lần, không tấn công | 306 pps ổn định | 3-20 lần + flood | 306 pps + flood |
|---|---|---|---|---|
| heldout_model | 0.0% (0.00%) | 0.0% (0.00%) | 18.8% (0.05%) | 47.9% (0.22%) |
| model1 | 0.0% (0.00%) | 2.1% (0.01%) | 2.1% (0.03%) | 10.4% (0.10%) |
| model2 | 0.0% (0.00%) | 0.0% (0.00%) | 3.1% (0.01%) | 14.6% (0.04%) |
| model3 | 0.0% (0.00%) | 0.0% (0.00%) | 29.2% (0.14%) | 35.4% (0.21%) |
| static | 100% (72.06%) | 100% (91.25%) | chưa chạy | chưa chạy |

Không tấn công: 6 tổ hợp × 8 episode; kèm flood: 12 × 8.

## Không làm được đúng như ràng buộc
- Đổi nhánh gửi nhiều (cả hai host, 50% kèm HTTP flood) làm không gian thành **114** tổ hợp, không còn 108: 6 benign-only, 6 gửi nhiều, 12 gửi nhiều kèm flood, 90 tấn công. Tập train của model held-out vì vậy gồm 60 tổ hợp tấn công và 24 tổ hợp khác, không phải 78.
- Nhánh gửi nhiều kèm flood bỏ qua cấu hình slot đang giấu, để model held-out không thấy trước.
- "Danh sách rỗng thì ra y như cũ": đúng với mọi seed không thuộc nhánh gửi nhiều (9.033/9.033 trong 10.000 seed so với `4a0ddbf`).
- O24 chưa hết: model lab vẫn đề xuất `unblock` 51-92% số bước (vô hại khi slot không có rule).

## Danh sách giấu
`scenarios/heldout_combos.json`, SHA-256 `3ff0430f4238baeabc22aaeb2cdaaad3342533d0e03b72330fcf8cec29a513ee`. Khóa: `loại|mức|b=slot benign|a=slot attacker`.
Thứ tự liệt kê 75 ứng viên nằm trong `attack_combos()`; dựng theo thứ tự khác sẽ ra danh sách khác.

## Lệnh đã chạy
```
python -m scripts.make_heldout
python -m scripts.train_ppo --train-seed 0 --out models/model1      (model2: seed 1, model3: seed 2)
python -m scripts.train_ppo --train-seed 0 --exclude scenarios/heldout_combos.json --out models/heldout_model
python -m scripts.export_ppo_npz --model models/model1/model.zip --model-id model1 --train-seed 0 --out models/model1/policy.npz --golden tests/fixtures/ppo_model1_golden.json
python -m scripts.export_ppo_npz ...                                (model2, model3, heldout_model, không golden)
python -m scripts.eval_heldout --model models/<tên>/policy.npz --out results/heldout_sim/<tên>.json
python -m pytest -q                                                 (1281 passed)
```
