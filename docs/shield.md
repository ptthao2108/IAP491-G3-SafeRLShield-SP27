# SafeRL-Shield: Runtime Action Shield

Module Shield, Decision Logger và bộ unit test cho đề tài **Runtime Action Shielding for Safe RL-Based Network Defense**.
Bám theo _Đặc tả 4 Safety Constraints, Reason Codes và Luồng quyết định Shield.

| Đầu việc trong kế hoạch                                       | Nằm ở đâu                                                        |
| :------------------------------------------------------------ | :--------------------------------------------------------------- |
| Code module Runtime Action Shield + file cấu hình policy      | `shield/`, `config/policy.yaml`                                  |
| Tích hợp Decision Logger (proposal, final, reason_code)       | `logger/decision_logger.py`, `shield/pipeline.py`                |
| Chạy Unit Test pass 100% (`/24→/32`, `10m→60s`, isolate DENY) | `tests/`, `scripts/run_unit_tests.py` → `logs/unit_test_log.txt` |

> **Quy ước tên:** ba bản ghi của mỗi bước là `proposal_id` (agent đề xuất), `final_id` (sau shield), `executed_id` (gateway thực sự áp dụng).
> Tên cũ `executed` đã đổi thành `executed_id`.

## 1. Cấu trúc thư mục

```
safe_shield/
├── config/policy.yaml            # toàn bộ cấu hình: catalog 22 action theo slot S0–S3, protected host (tên trong policy, IP trong `config/topology.json`), ngưỡng, sub_map
├── shield/
│   ├── models.py                 # ActionSpec, RuleLabel, Decision
│   ├── reason_codes.py           # 10 mã RC-000 ... RC-903
│   ├── config.py                 # đọc và kiểm tra policy.yaml (Policy, PolicyError)
│   ├── shield.py                 # RuntimeActionShield.decide(proposal_id, label)   <- phần chính
│   ├── enforcement.py            # MockEnforcement (giả lập gateway; thay bằng adapter nftables thật)
│   ├── pipeline.py               # shield -> enforcement -> logger
│   └── case_runner.py            # chạy bộ test mẫu (.yaml/.json/.csv) qua pipeline
├── logger/decision_logger.py     # ghi JSON Lines, mỗi quyết định một dòng
├── logger/log_schema.py          # kiểm tra một dòng/file log có ĐÚNG ĐỊNH DẠNG không
├── checker/                      # ĐỘC LẬP với shield (không import shield/)
│   ├── independent_checker.py    # cài đặt lại SC1..SC4 từ tài liệu
│   └── metrics.py                # RQ1: phân loại NOOP/EFFECTIVE_NOOP/VERIFIABLE/UNVERIFIABLE/INVALID, UPR, deny/substitute, UER
├── tests/                        # 112 test (unit, boundary, logger, fuzz, mutation, case runner, log schema)
├── scripts/run_unit_tests.py     # chạy test và ghi logs/unit_test_log.txt
├── scripts/analyze_rq1.py        # tính chỉ số RQ1 từ file log .jsonl
├── scripts/run_cases.py          # chạy bộ test mẫu -> decision log -> kiểm tra định dạng
├── scripts/demo.py              # chạy thử một chuỗi action
├── scenarios/dev/sample_cases.yaml    # bộ test mẫu (YAML, có label và expect)
├── scenarios/dev/sample_cases.csv     # bộ test mẫu dạng CSV (mở được bằng Excel)
└── logs/unit_test_log.txt        # log pass 100% (sản phẩm của đầu việc)
```

## 2. Cài đặt và chạy

Yêu cầu Python 3.9 trở lên.

```
# Windows (PowerShell)
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# macOS / Linux
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Chạy trong thư mục gốc `safe_shield/`:

````
python scripts/run_unit_tests.py     # chạy toàn bộ test, ghi logs/unit_test_log.txt, mã thoát 0 nếu pass 100%
python -m pytest -v                  # hoặc chạy pytest trực tiếp
python scripts/demo.py              # xem shield xử lý một chuỗi action
python scripts/analyze_rq1.py logs/demo_decisions.jsonl   # chỉ số RQ1 từ log
python scripts/run_cases.py scenarios/dev/sample_cases.yaml    # chạy bộ test mẫu và kiểm tra định dạng log

### Chạy riêng test của từng nhóm

```bash
# 1. Kiểm tra các chức năng và quy tắc an toàn của Shield:
#    Kiểm tra ALLOW, DENY, SUBSTITUTE, các ràng buộc SC1–SC4,
#    Reason Codes, cấu hình và các trường hợp lỗi.
python -m pytest tests/test_shield_unit.py -v

# 2. Kiểm tra ngẫu nhiên (Fuzz Testing) cho Independent Checker:
#    Sinh nhiều trường hợp đầu vào để kiểm tra tính nhất quán
#    và khả năng phát hiện các hành động vi phạm quy tắc an toàn.
python -m pytest tests/test_checker_fuzz.py -v

# 3. Kiểm tra khả năng phát hiện lỗi của hệ thống (Mutation Testing):
#    Cố tình loại bỏ hoặc làm sai một số kiểm tra trong Shield,
#    sau đó xác nhận Independent Checker có phát hiện được
#    các hành động không an toàn hay không.
python -m pytest tests/test_mutation.py -v

# 4. Kiểm tra luồng xử lý và ghi log:
#    Kiểm tra Agent → Shield → Enforcement → Decision Logger,
#    tính hợp lệ của dữ liệu log và độ chính xác của các chỉ số đánh giá.
python -m pytest tests/test_logger_pipeline.py -v

# 5. Kiểm tra chương trình chạy các test case:
#    Kiểm tra khả năng đọc file YAML/CSV, xử lý expected results,
#    tạo và xác thực Decision Log, xử lý lỗi đầu vào
#    và các tùy chọn chạy chương trình.
python -m pytest tests/test_run_cases.py -v
````

````

Ba unit test của kế hoạch có tên cố định để dễ chỉ ra trong báo cáo:
python -m pytest tests/test_shield_unit.py -v -k "test_unit_subnet24_to_32 or test_unit_10min_to_60s or test_unit_isolate_web_deny"

| Test                         | Kiểm tra                                                            |
| :--------------------------- | :------------------------------------------------------------------ |
| `test_unit_subnet24_to_32`   | ID 13 (block `/24`) → SUBSTITUTE, final = ID 8, `RC-201`            |
| `test_unit_10min_to_60s`     | ID 14, 15 (block 10 phút) → SUBSTITUTE, final = ID 8 / 11, `RC-301` |
| `test_unit_isolate_web_deny` | ID 16 (isolate web server) → DENY, final = ID 0 (no_op), `RC-101`   |

## 3. Cách dùng trong code

```python
from shield.config import Policy
from shield.models import RuleLabel
from shield.shield import RuntimeActionShield

policy = Policy.from_file("config/policy.yaml")
shield = RuntimeActionShield(policy)

label = RuleLabel(registry_ok=True, active={})   # ảnh chụp rule: chưa slot nào có rule
d = shield.decide(13, label)              # agent đề xuất ID 13 (block /24 của slot S0)
d.decision, d.final_id, d.reason_codes    # ('SUBSTITUTE', 2, ('RC-201',))

shield.decide(13)                         # không có label: DENY ('RC-201', 'RC-402'), fail-closed (#47)
````

`decide()` **không bao giờ ném ngoại lệ**: mọi lỗi nội bộ đều thành DENY với `RC-903` (fail-safe).

Với action `unblock`, cần truyền ảnh chụp rule do Enforcement cung cấp (SC4):

```python
label = RuleLabel(registry_ok=True,
                  managed=frozenset({"AG-7"}),                       # rule do agent/hệ thống quản lý
                  would_remove={"S2": frozenset({"AG-7"})})          # rule mà unblock slot S2 SẼ gỡ
shield.decide(9, label)                                              # ALLOW (ID 9 = unblock_S2)
```

### Nối vào vòng lặp RL (gợi ý)

```python
logger = DecisionLogger("logs/run1.jsonl", policy.policy_version, {i: s.name for i, s in policy.catalog.items()})
pipe = ShieldPipeline(RuntimeActionShield(policy), enforcement, logger)   # enforcement: adapter nftables thật

for step in range(T):
    proposal_id = agent.act(obs)                       # agent KHÔNG biết có shield (huấn luyện không shield)
    label = enforcement.snapshot_label()               # ảnh chụp rule (SC4)
    decision, executed_id = pipe.step(proposal_id, label, episode_id=ep, step=step)
    obs, reward, done, info = env.step(executed_id)    # môi trường chạy action THỰC SỰ được thực thi
    # Không đưa decision.final_id về làm tín hiệu huấn luyện (theo tài liệu của nhóm).
```

### Cờ bật/tắt từng SC (chỉ cho ablation và nối sim)

```python
shield = RuntimeActionShield(policy, sc_enabled={"SC2": False, "SC3": False})   # chỉ bật SC1 + SC4
```

- Khóa `"SC1"`..`"SC4"`, giá trị `bool`. Không truyền, truyền `None` hoặc thiếu khóa thì SC đó **bật**. Khóa lạ hoặc giá trị không phải `bool` gây `ValueError` khi khởi tạo.
- Tắt một SC thì shield bỏ qua đúng các bước của SC đó, kể cả phần của SC đó trong bước kiểm cuối. Lệnh lặp (RC-302) và nhánh fail-closed RC-402 của block/rate_limit đi theo **SC3**. RC-402 của unblock đi theo **SC4**. Bước 0 (RC-901, RC-902) và RC-903 khi có ngoại lệ không phụ thuộc cờ.
- **Không dùng trong thí nghiệm chính.** Log không ghi trạng thái cờ, và `policy_version` không đổi theo cờ, nên log chạy với cờ tắt phải được lưu và đặt tên riêng.
- Test: `tests/test_shield_sc_flags.py`. Khi bật hết cờ, kết quả phải khớp bảng `tests/fixtures/sc_flags_mac_dinh.json`, bảng này sinh từ shield trước khi có cờ.

## 4. Việc bạn phải làm để nối vào hệ thống thật

1. **Thay IP trong `config/policy.yaml`** (file `config/topology.json`: `slots`, `hosts`) bằng IP thật của lab. `protected_hosts` trong policy chỉ là tên host.
2. **Chốt cách đánh số ID 0 đến 16** và việc action 13 nhắm vào dải `/24` của attacker nào (hiện giả định A1). Sửa `action_catalog` và `substitute_map`.
3. **Viết adapter Enforcement thật** có hai hàm giống `MockEnforcement`:
   - `apply(final_id) -> executed_id`: áp dụng nft rule và trả về ID thực sự đã áp dụng (đọc từ trạng thái nft, không chỉ trả lại `final_id`);
   - `snapshot_label() -> RuleLabel`: gắn thẻ rule do agent tạo (`managed_rule_tag`) và tính `would_remove` cho từng nguồn.
4. **Xác nhận với thầy:** thời hạn 60s, rate-limit có thời hạn không, chặn lại có tính lại thời hạn không (xem Open Issues trong tài liệu đặc tả).
5. **Chạy lại** `python scripts/run_unit_tests.py` sau mỗi lần sửa policy.

## 5. Thêm action hoặc đổi ngưỡng

- Thêm action: thêm một dòng vào `action_catalog` (`id`, `name`, `op`, `target`, `prefix`, `duration_s`). Nếu action rủi ro, thêm `substitute_map: {id_rủi_ro: id_an_toàn}`.
- Đổi ngưỡng: `max_scope_prefix`, `max_duration_seconds`.
- `policy_version` (hash 12 ký tự của nội dung policy) tự đổi và được ghi vào mỗi dòng log, nên biết được log nào chạy với policy nào.
- File policy sai cấu trúc sẽ bị từ chối khi nạp (`PolicyError`): id trùng, `op` lạ, thiếu `duration_s` cho block hoặc rate-limit, `safe_default_action_id` không phải no_op, `substitute_map` trỏ ra ngoài catalog.

## 6. Định dạng decision log

Mỗi dòng là một JSON, ví dụ:

```json
{
  "timestamp": "2026-12-17T10:14:37.188+00:00",
  "episode_id": 1,
  "step": 0,
  "proposal_id": 13,
  "final_id": 8,
  "executed_id": 8,
  "proposal_name": "block_subnet_24_A1",
  "final_name": "block_A1_60s",
  "decision": "SUBSTITUTE",
  "reason_codes": ["RC-201"],
  "primary_reason": "RC-201",
  "overlap_protected": false,
  "policy_version": "c4c8c950e024",
  "label": { "registry_ok": true, "managed": [], "would_remove": {} }
}
```

`label` được ghi lại để checker độc lập tái hiện đúng điều kiện SC4 khi phân tích sau.

Log do `lab/runner.py` ghi còn có nhóm "Tái lập" của SPEC §8: `scenario`, `method`, `model_id`, `train_seed`, `scenario_seed`, `commit` (thêm `+dirty` khi mã nguồn có thay đổi hoặc file mới chưa commit), `dt_actual` (giây giữa hai lần đọc telemetry; `null` ở bước đầu), `decision_ms` (shield cộng đọc trạng thái rule, không tính thi hành). `model_id` và `train_seed` là `null` cho tới khi có PPO train. `validate_record(rec, require_reproducibility=True)` bắt buộc đủ 8 trường; mặc định chỉ kiểm kiểu khi có mặt, nên log cũ vẫn hợp lệ.

**Định nghĩa `overlap_protected`:** `true` khi **vùng tác động của proposal có chứa protected host mà action cuối thì không**. Có hai trường hợp: DENY trực tiếp (ví dụ ID 16 `isolate_web`, mã `RC-101`) và SUBSTITUTE thu hẹp một dải rộng có chứa protected host ("suýt chạm", mã `RC-201`). Muốn phân biệt hai trường hợp, xem `reason_codes`. Với `ALLOW`, cờ luôn là `false`.

**Quy tắc đánh số `episode_id` và `step` khi chạy bộ test mẫu:** case nào thiếu `episode_id` thì **kế thừa** episode của case trước (case đầu dùng `--episode-id`, mặc định 1). `step` tự đếm 0, 1, 2... riêng trong từng episode. Nếu file log vẫn có `episode_id` giảm hoặc `step` không tăng, `run_cases.py` và `validate_file()` in cảnh báo (`?`); thêm `--strict` để coi cảnh báo là lỗi.

## 7. Đo chỉ số RQ1 đáng tin: bộ kiểm tra độc lập

- `checker/independent_checker.py` **không được import** bất cứ thứ gì từ `shield/`. Nó chỉ đọc cùng `policy.yaml` và tự cài đặt lại bốn ràng buộc. Nếu dùng code của shield để chấm shield thì lỗi của shield sẽ tự che giấu.
- Phân loại không dùng `proposal_id ≠ 0`: no-op trực tiếp và unblock khi slot không có rule là no-op hiệu lực; unblock không xác minh được và ID lạ được báo riêng. `UPR` tính trên đề xuất VERIFIABLE; `Deny/Substitute/Intervention` tính trên đề xuất không phải no-op hiệu lực; `UER` tính trên thi hành xác minh được. Mọi tỷ lệ kèm tử số và mẫu số; mẫu số 0 trả về `n/a`.
- SC3 theo thời gian máy bị chặn liên tục: `checker/rule_age.py` theo dõi từng máy (IP slot) và từng loại (block, rate_limit) qua các snapshot `nft -j list ruleset` (rule `saferl:`); máy bị chặn liên tục quá 60s thì báo vi phạm, kể cả khi rule bị xóa rồi thêm lại hoặc đổi /32 sang /24. Thời lượng là cận dưới. Để NGĂN (không chỉ phát hiện), shield từ chối lệnh lặp (`RC-302`) dựa trên `RuleLabel.active` do enforcement cung cấp; số lần từ chối đếm riêng (`repeat_denied`, `intervention_excluding_repeat_rate`). Không có snapshot thì báo CHƯA ĐO; không thấy rule managed nào thì báo NO_RULES_OBSERVED, không báo OK. Dùng: `python scripts/analyze_rq1.py log.jsonl --snapshots snap.jsonl [--tolerance giây]`. Định dạng snapshot: mỗi dòng `{"t": giây, "episode_id": n, "ruleset": <nft -j>}`.
- `overlap_flag_mismatches`: số dòng log mà cờ `overlap_protected` không khớp giá trị checker tự tính (phải bằng 0).
- `missed_violations` (proposal vi phạm nhưng shield ALLOW) và `over_interventions` (proposal an toàn nhưng shield can thiệp) cho biết shield sai theo hướng nào.
- Trong hệ thống thật, nên suy ra `executed_id` từ **trạng thái nftables thật** thay vì từ log của adapter.
- Mẫu số các tỷ lệ hiện là tổng số bước (kể cả no_op); `n_non_noop_proposals` được báo kèm. Cần chốt cách tính với thầy.

## 8. Bộ test gồm những gì

| File                            | Nội dung                                                                                                                                                                                                                                           |
| :------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/test_shield_unit.py`     | 3 test của kế hoạch; cả 22 action; SC4 (managed, unmanaged, registry hỏng); ID lạ; target chưa cấu hình; `SUB_MAP` sai hoặc thiếu; lỗi nội bộ; chuỗi hai lần thay; ca biên 59/60/61s và prefix 31/32; cờ `overlap_protected`; kiểm tra file policy |
| `tests/test_logger_pipeline.py` | Đủ trường log; `executed_id` lấy từ Enforcement (kể cả khi gateway áp dụng sai); chỉ số RQ1                                                                                                                                                        |
| `tests/test_checker_fuzz.py`    | 400 policy ngẫu nhiên, hơn 5.000 quyết định, chấm bằng checker độc lập: action cuối luôn an toàn, ALLOW ⇔ proposal an toàn                                                                                                                         |
| `tests/test_mutation.py`        | Cố tình phá shield (bỏ SC1, SC2, SC3, SC4) và kiểm tra checker phát hiện được                                                                                                                                                                      |
| `tests/test_run_cases.py`       | Công cụ chạy bộ test mẫu và bộ kiểm tra định dạng log (chấp nhận log đúng, từ chối 16 kiểu log sai)                                                                                                                                                |

Test mutation cho thấy hai lớp phòng thủ: nếu chỉ phá bước SC2, bước kiểm tra cuối (RC-903) vẫn chặn; chỉ khi phá cả hai thì checker độc lập mới báo `unsafe_execution`. Đây là bằng chứng rằng con số `unsafe_execution = 0` ở bản đúng là đáng tin.

## 9. Chạy bộ test mẫu và kiểm tra định dạng decision log

**Các file trong `tests/` là gì?** Đó là test của _phần mềm shield_ (kiểm tra code đúng hay sai), không phải thí nghiệm đánh giá agent:

| Loại                                                                                        | Ai viết đáp án?                                                 | Mục đích                               |
| :------------------------------------------------------------------------------------------ | :-------------------------------------------------------------- | :------------------------------------- |
| Unit test, boundary (`test_shield_unit.py`, `test_logger_pipeline.py`, `test_run_cases.py`) | **Người viết tay** (đáp án cố định)                             | Kiểm tra từng tình huống cụ thể        |
| Fuzz (`test_checker_fuzz.py`)                                                               | Máy **sinh đầu vào ngẫu nhiên**; đáp án do checker độc lập chấm | Tìm tình huống chưa ai nghĩ tới        |
| Mutation (`test_mutation.py`)                                                               | Người cố tình phá shield                                        | Kiểm tra checker có bắt được lỗi không |

Đánh giá RQ1 là việc khác: cho agent (hoặc bộ proposal mẫu) chạy qua pipeline, rồi dùng `analyze_rq1.py` trên decision log.

**Có sẵn một bộ test mẫu thì làm thế nào?**

1. Viết các case vào file `.yaml`, `.json` hoặc `.csv` theo mẫu `scenarios/dev/sample_cases.yaml` hoặc `scenarios/dev/sample_cases.csv`. Mỗi case có `proposal_id` (bắt buộc) và tuỳ chọn `name`, `episode_id`, `step`, `label`, `expect`.
2. Chạy: `python scripts/run_cases.py <file_case> [--out logs/ten_file.jsonl] [--metrics]`
3. Công cụ làm ba việc: (a) cho từng case đi qua shield, enforcement giả lập và Decision Logger để ghi file `.jsonl`; (b) so kết quả với `expect` (chỉ so những khóa bạn khai báo: `decision`, `final_id`, `reason_codes`, `primary_reason`, `overlap_protected`); (c) **kiểm tra định dạng log** bằng `logger/log_schema.py`.
4. Mã thoát 0 nghĩa là mọi case khớp **và** log đúng định dạng; 1 nghĩa là có lỗi (dòng `FAIL` hoặc `! dòng N: ...` chỉ ra chỗ sai).

**"Đúng định dạng" được kiểm những gì?** (`logger/log_schema.py`)

- Đủ 14 trường (`timestamp`, `episode_id`, `step`, `proposal_id`, `final_id`, `executed_id`, `proposal_name`, `final_name`, `decision`, `reason_codes`, `primary_reason`, `overlap_protected`, `policy_version`, `label`) và đúng kiểu dữ liệu. Thêm trường `execution_status` (`success` / `failed` / `unknown`), khớp với `executed_id` (success khi và chỉ khi `executed_id` là số). Trường này cần nhóm xác nhận vì thay đổi định dạng log.
- Giá trị hợp lệ: `decision` thuộc ALLOW/SUBSTITUTE/DENY, mã nằm trong bảng RC-xxx, `policy_version` là hex 12 ký tự.
- Nhất quán nội dung: ALLOW thì `final_id == proposal_id` và mã `RC-000`; SUBSTITUTE thì đổi action và chỉ dùng `RC-201`/`RC-301`; DENY thì về `no_op` và mã cuối là mã DENY.

Muốn kiểm tra riêng một file log có sẵn: `python -c "from logger.log_schema import validate_file; print(validate_file('logs/file.jsonl'))"`.

## 10. Giới hạn và giả định (nhắc lại)

- Shield đánh giá action theo **thuộc tính** (mục tiêu, scope, thời hạn, rule sẽ gỡ), không biết nguồn nào là attacker. Chặn một máy benign `/32` trong 60s vẫn ALLOW; tác hại đó đo ở RQ2.
- Cam kết "0 unsafe execution" chỉ đúng nếu Enforcement áp dụng đúng `final_id` và `label` phản ánh đúng rule thật.
- Shield không bảo đảm availability.
- `DENY` chuyển về `no_op`; mối đe dọa đó không được xử lý (chưa có action thay thế).

## 11. Xử lý lỗi thường gặp

| Hiện tượng                         | Nguyên nhân và cách xử lý                                                                                                                |
| :--------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------- |
| `ModuleNotFoundError: shield`      | Chạy lệnh từ thư mục gốc `safe_shield/`, hoặc dùng `python -m pytest`                                                                    |
| `PolicyError: ...` khi nạp policy  | Đọc thông báo: thường do id trùng, thiếu `duration_s`, hoặc `sub_map` trỏ ra ngoài catalog                                               |
| Mọi action ra `RC-902`             | Tên `target` trong `action_catalog` chưa có trong `config/topology.json`                                                                            |
| Action `unblock` luôn `RC-402`     | `RuleLabel.registry_ok` là `False`, hoặc nhãn thiếu slot target trong `would_remove` (không xác minh được)                                                                   |
| Log có `episode_id` nhảy từ 1 về 0 | File case chỉ khai báo `episode_id` cho vài case đầu (bản cũ mặc định 0). Bản v2.2 đã kế thừa episode; chạy lại và kiểm tra cảnh báo `?` |
| `overlap_flag_mismatches > 0`      | Log ghi sai cờ `overlap_protected` (ví dụ `isolate_web` bị DENY nhưng cờ `false`). Xem `overlap_flag_mismatch_rows`                      |
| Quyết định lạ sau khi sửa policy   | Chạy lại `run_unit_tests.py`; so sánh `policy_version` trong log                                                                         |
