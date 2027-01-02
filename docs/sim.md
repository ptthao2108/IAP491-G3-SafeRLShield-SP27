# Simulator SafeRL-Shield

`sim/env.py`, class `SafeRLShieldEnv` (Gymnasium). Không có shield: mọi action, kể cả action vi phạm, đều được thực thi. Số liệu từ sim **không phải kết quả RQ**.

## Giao diện
- Observation `Box(0, 1, (18,))`: 4 slot × (`pkt_rate`, `new_conn_rate`, `threshold_events`, `restrict_state`), rồi `http_success_rate`, `latency_p95`.
- Action `Discrete(22)`: `contract/actions.py`.
- Reward: `contract/reward.py`.
- Episode 200 bước, mỗi bước 5 giây; hết bước trả `truncated=True`.
- Hiệu chỉnh: `config/experiment.yaml`; các hằng `LAB_*` và giả định ghi ở đầu `sim/env.py`.

## Trạng thái rule
| Biến | Nội dung |
|---|---|
| `_rules` | Rule /32: `{slot: [op, giây còn lại]}`, `op` là `rate_limit` hoặc `block` |
| `_subnet` | Giây còn lại của rule /24 |
| `_isolate` | Giây còn lại của isolate web |

Lệnh lặp cùng loại thay rule và tính lại thời hạn. `rate_limit` lên slot đang block bị bỏ qua. `unblock` chỉ gỡ rule /32.

## Lệnh
```
pip install -r requirements-train.txt
python -m pytest -q tests/test_sim_env.py
python -m scripts.train_ppo --train-seed 0 --out models/<tên mới>
python -m scripts.eval_sim --model models/model1/model.zip --seed-start 20000
```
`train_ppo` mặc định ghi vào `models/model1`, nên luôn truyền `--out` để không ghi đè.

## Tài liệu liên quan
- `docs/heldout-sim.md`: held-out và benign gửi nhiều.
- `docs/MANH_HANDOFF.md`: các model đang dùng.
- `results/pilot_sim/`: báo cáo pilot cũ (17 action, 1 seed), chỉ để tham khảo. Mã và model của pilot đó đã xóa khỏi repo, còn trong lịch sử git.
