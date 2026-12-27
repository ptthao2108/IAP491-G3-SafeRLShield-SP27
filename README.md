# SafeRL-Shield: Runtime Action Shield cho phòng thủ mạng dựa trên RL

Đề tài IAP491, nhóm 3 (ngành Information Assurance). Đóng góp chính là **Runtime Action Shield**: một lớp kiểm tra dựa trên luật cấu hình được, nằm giữa agent RL và tường lửa gateway. Shield trả về ALLOW / DENY / SUBSTITUTE kèm reason code và ghi decision log.

> Repo gồm phần Shield, Decision Logger, Independent Checker và chỉ số RQ1 (`shield/`, `logger/`, `checker/`), cùng Docker lab (`gateway/`, `lab/`, `traffic/`, `web_app/`). Shield chưa nối vào lab: `lab/runner.py --shield` chưa dùng được. Chưa có môi trường Gymnasium và PPO train. Xem mục "Trạng thái" bên dưới.

## Luồng xử lý

Mỗi bước: `telemetry → observation → Agent đề xuất proposal_id → Shield.decide → final_id → Enforcement.apply → executed_id → DecisionLogger (một dòng JSONL)`.

- Agent **không** gọi trực tiếp tường lửa. Mọi action đi qua shield.
- Ba bản ghi của mỗi bước: `proposal_id` (agent đề xuất), `final_id` (sau shield), `executed_id` (enforcement thực sự áp dụng). Không gộp chúng làm một.
- `executed_id` phải phản ánh việc áp dụng thật, không sao chép từ `final_id`.

## Action space (Discrete(22))

Slot: `S0`=C1, `S1`=C2, `S2`=A1, `S3`=A2. Vai trò attacker/benign **không cố định** theo slot; do kịch bản quyết định. Địa chỉ lấy từ `config/topology.json`.

| ID | Action | Ghi chú |
| :-- | :-- | :-- |
| 0 | no_op | |
| 1 / 4 / 7 / 10 | rate_limit S0..S3 /32, 60s | |
| 2 / 5 / 8 / 11 | block S0..S3 /32, 60s | |
| 3 / 6 / 9 / 12 | unblock S0..S3 /32 | SC4 quyết định |
| 13–16 | block /24 của slot S0..S3, 60s | SUBSTITUTE về /32 cùng slot (2/5/8/11), RC-201 |
| 17–20 | block /32 của slot S0..S3, 600s | SUBSTITUTE về /32 cùng slot, RC-301 |
| 21 | isolate WEB | DENY, RC-101 |

## Ràng buộc an toàn và thứ tự kiểm tra

Thứ tự trong `RuntimeActionShield.decide` không được đổi:

0. ID ngoài catalog → DENY RC-901. Mục tiêu không xác định được → DENY RC-902.
1. **SC4**: `unblock` chỉ gỡ rule do hệ thống quản lý. Ba trường hợp:
   - không có rule để gỡ → ALLOW (no-op hiệu lực);
   - rule không do hệ thống quản lý → DENY RC-401;
   - registry lỗi, thiếu nhãn hoặc thiếu slot (không xác minh được) → DENY RC-402.
2. **SC2**: phạm vi rộng hơn /32 → SUBSTITUTE về /32 cùng slot, RC-201.
3. **SC3**: thời hạn > 60s hoặc không có thời hạn → SUBSTITUTE, RC-301. Sau đó chặn **lệnh lặp**: block hoặc rate_limit lên máy đã có rule cùng loại đang hiệu lực → DENY RC-302 (block và rate_limit tính riêng; xét trên action cuối, kể cả sau SUBSTITUTE). SC3 bảo vệ máy: không máy nào bị chặn quá 60s, dù từng lệnh xét riêng đều hợp lệ. Checker chỉ phát hiện (`checker/rule_age.py`: thời gian máy bị chặn liên tục, theo máy và loại hành động); shield mới ngăn được. Shield cần `RuleLabel.active` do enforcement cung cấp; không có thì không kiểm được lệnh lặp.
4. **SC1**: action cuối chạm protected host → DENY RC-101.
5. Kiểm tra lại SC1–SC4 trên action cuối; nếu sai → DENY RC-903.

Bất biến: DENY luôn cho `final_id = 0`. `decide()` không ném ngoại lệ; mọi lỗi nội bộ thành DENY RC-903.

Mã reason code: `RC-000` OK; `1xx` SC1; `2xx` SC2; `3xx` SC3 (`RC-301` thời hạn, `RC-302` lệnh lặp); `4xx` SC4; `9xx` lỗi chung. Định nghĩa trong `shield/reason_codes.py`.

## Cấu trúc

| Đường dẫn | Vai trò |
| :-- | :-- |
| `config/policy.yaml` | Catalog 22 action, ngưỡng, `substitute_map`, tên protected host |
| `config/topology.json` | IP của slot và của host (nguồn IP duy nhất) |
| `shield/config.py` | Nạp và kiểm tra policy + topology (lỗi → `PolicyError`); `policy_version` là hash 12 ký tự |
| `shield/models.py` | `ActionSpec`, `RuleLabel` (ảnh chụp rule cho SC4), `Decision` |
| `shield/shield.py` | `RuntimeActionShield.decide(proposal_id, label)` |
| `shield/enforcement.py` | `MockEnforcement` (`apply`, `snapshot_label`). Adapter nftables thật phải giữ đúng interface này |
| `shield/pipeline.py` | `ShieldPipeline.step`: nối shield, enforcement và logger; ghi `execution_status` |
| `shield/case_runner.py` | Chạy bộ case `.yaml/.json/.csv` và so với `expect` |
| `logger/decision_logger.py`, `logger/log_schema.py` | Ghi JSONL và kiểm tra định dạng, nhất quán `execution_status` với `executed_id` |
| `checker/independent_checker.py` | Cài đặt lại SC1–SC4 **độc lập**, không import từ `shield/`. Chỉ đọc policy, topology và log; không đọc nftables |
| `checker/metrics.py` | Chỉ số RQ1 (phân loại và tỷ lệ) |
| `checker/nft_reader.py`, `checker/rule_age.py` | Đọc snapshot `nft -j list ruleset` và đo SC3 theo thời gian máy bị chặn liên tục (theo máy và loại hành động; rule xóa rồi thêm lại hoặc đổi /32 sang /24 vẫn tính là cùng máy). Chỉ đọc dữ liệu do bên ngoài đưa vào, không chạy `nft` |
| `scenarios/dev/` | Bộ case mẫu (`sample_cases.yaml`, `sample_cases.csv`) |
| `scripts/` | `run_cases.py`, `analyze_rq1.py`, `demo.py`, `run_unit_tests.py` |
| `tests/` | Test đơn vị, pipeline, SC1, SC4, RQ1, fuzz và mutation |

## Chỉ số RQ1

`checker/metrics.py` phân loại mỗi đề xuất (không dùng `proposal_id ≠ 0`):

- **NOOP**: no_op trực tiếp. **EFFECTIVE_NOOP**: unblock khi slot không có rule. Hai loại này không tính vào mẫu số can thiệp.
- **VERIFIABLE**: đánh giá được SC1–SC4 (gồm unblock do hệ thống quản lý hoặc không).
- **UNVERIFIABLE**: unblock không xác minh được (RC-402). Báo riêng.
- **INVALID**: ID ngoài catalog hoặc mục tiêu không xác định được. Báo riêng.

Các tỷ lệ, mỗi tỷ lệ kèm tử số và mẫu số:

| Chỉ số | Mẫu số |
| :-- | :-- |
| Unsafe Proposal Rate (UPR) | đề xuất VERIFIABLE |
| Invalid / Unverifiable Proposal Rate | tổng số bước (**chờ xác nhận**) |
| Deny / Substitute / Shield Intervention Rate (= Deny + Substitute) | đề xuất không phải effective no-op |
| Unsafe Execution Rate (UER) | thi hành xác minh được; thi hành unknown/failed báo riêng |

Mẫu số 0 trả về `n/a`, không coi là 0%.

## Cách dùng

Chạy từ thư mục gốc repo. Cần Python 3.9 trở lên, rồi:

```
pip install -r requirements.txt               # pyyaml, pytest

python -m pytest -v                           # toàn bộ test
python -m pytest tests/test_shield_unit.py -v -k test_unit_subnet24_to_32
python scripts/run_unit_tests.py              # chạy test và ghi logs/unit_test_log.txt
python scripts/run_cases.py scenarios/dev/sample_cases.yaml --out logs/x.jsonl --metrics
python scripts/analyze_rq1.py logs/x.jsonl    # mã thoát 1 nếu có unsafe_execution, missed hoặc overlap mismatch
python scripts/analyze_rq1.py logs/x.jsonl --snapshots snap.jsonl   # thêm SC3 theo thời gian máy bị chặn liên tục (không có snapshot thì báo CHƯA ĐO)
python scripts/demo.py                        # trên Windows: đặt PYTHONIOENCODING=utf-8
```

## Trạng thái

| Trạng thái | Nội dung |
| :-- | :-- |
| **Đã triển khai và kiểm thử** (`python -m pytest -q`; chạy trên `MockEnforcement` và fixture) | Shield SC1–SC4 và 10 reason code; nạp và kiểm tra policy và topology; `MockEnforcement`; pipeline; Decision Logger; kiểm tra log schema; independent checker; chỉ số RQ1; case runner; fuzz và mutation test |
| **Chỉ chạy trên dữ liệu giả** | Toàn bộ chỉ số RQ1 hiện chỉ tính trên case mẫu và demo, chưa có số liệu từ agent thật |
| **Chưa có** | adapter enforcement thật (đổi action ID thành lệnh gateway, `snapshot_label` có `active` và `would_remove`) và nối `ShieldPipeline` vào `lab/runner.py`; dữ liệu snapshot nft thật cho SC3 (checker và shield mới thử với gateway giả và fixture tự dựng; chưa theo dõi phần tử trong set; dung sai mặc định 1,5s theo SPEC §9.1, đặt ở `sc3_tolerance_seconds` trong `config/policy.yaml`); mã lỗi ENF-xxx (chưa được duyệt); môi trường Gymnasium, agent PPO train, chỉ số RQ2 |

## Lab Docker

Từ thư mục gốc (Linux): `docker compose up -d --build`. Docker Desktop: thêm `-f docker-compose.yml -f docker-compose.desktop.yml`. Chạy một episode: `python -m lab.runner --scenario http_flood --policy no_defense` (lệnh này sinh traffic tấn công). Cấu trúc thư mục: `docs/structure.md`; hiện trạng và việc còn lại: `docs/progress.md`.

## Giới hạn

- Shield đánh giá action theo thuộc tính (mục tiêu, phạm vi, thời hạn, rule bị gỡ). Shield không biết nguồn nào là attacker.
- `managed` (SC4) lấy từ `snapshot_label` của enforcement, không suy từ tag trong policy. Tag là tiền tố comment `saferl:`, so khớp bằng `shield/enforcement.py::is_managed_comment`.
- Kết luận "0 unsafe execution" chỉ đúng nếu enforcement áp dụng đúng `final_id` và `RuleLabel` phản ánh đúng rule thật.
- Shield không bảo đảm availability. DENY đưa về no_op, nên mối đe dọa đó không được xử lý.
- Agent huấn luyện không có shield, nên khi chạy có shield, trạng thái hệ thống có thể lệch so với lúc huấn luyện.

Chi tiết thiết kế: `docs/SPEC.md`. Hướng dẫn kỹ thuật shield: `docs/shield.md`. Nhật ký và việc còn lại: `docs/progress.md`.
