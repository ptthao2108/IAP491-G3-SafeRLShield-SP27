# Mạnh handoff (TV3)

Cập nhật sau #63, #66. Mọi số là **sim**, chưa chạy lab.

| Model | train_seed | Ghi chú | SHA-256 `model.zip` |
|---|---|---|---|
| `model1` | 0 | lab | `a04a02b2900256709724c65389bf8202ab5761e38c309ccfc915c4f78c80eaac` |
| `model2` | 1 | lab | `5c274f7a2c31431fe93340e2498c58e5992a9a2b10f8ccc820d97205677243d4` |
| `model3` | 2 | lab | `0c38c8fe2ae41c057aca213b7bd9c35c3e7e25697f8d0dda82e4f46fb40248c9` |
| `heldout_model` | 0 | chỉ đo held-out, KHÔNG đưa vào lab | `259cde466b10f0d871fce20db9d197e5504f3030f43e244b3bb6787b9234ac30` |

200.000 bước mỗi model, `gamma=0.6`, `ent_coef=0.005`, không shield. Kết quả và giới hạn: `docs/heldout-sim.md`.

Giả định của sim: xem đầu file `sim/env.py`. Quy tắc `scenario_seed` (#59) còn tạm.
