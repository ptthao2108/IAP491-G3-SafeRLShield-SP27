# Cấu trúc repo

Nguyên tắc: một nguồn duy nhất cho contract và policy. Sim và lab dùng chung `shield/` và `policies/`. Giữ tên thư mục của nhánh `minanh` để không phải sửa import. Không thêm framework.

## Cây thư mục

Chú thích: mục không đánh dấu đã có trong nhánh nền (thư mục rỗng có `.gitkeep`). `[từ minanh]`, `[từ minh]`, `[mới]`, `[chưa có]` là chưa có file thật, xem "Trạng thái nhánh nền" bên dưới.

```
.
├── README.md                 # có sẵn, sẽ viết lại sau merge
├── requirements.txt  pytest.ini  conftest.py   # [từ minanh] chưa tạo, xem "File ở root"
├── .gitignore                # __pycache__/ *.pyc /logs/ test_private/ .claude/
├── .gitattributes            # * text=auto eol=lf (hết nhiễu CRLF/LF giữa các máy)
├── .github/CODEOWNERS
├── docs/
│   ├── SPEC.md               # chuẩn đối chiếu
│   ├── structure.md          # file này
│   ├── quickstart.md         # chạy lab từng bước (dựng, kiểm, chạy episode, chạy test)
│   ├── progress.md           # tiến độ, cập nhật trước mỗi commit
│   ├── review.md             # rà soát (mã R, O, Y) và đề xuất cho Minh, TV3
│   ├── design-system.md      # thiết kế tổng thể, bảng thông số đã chốt và căn cứ, checker, đo nền
│   └── merge-guide.md        # quy trình chung: lấy dev về nhánh mình, sửa, đưa vào dev; xung đột tự quyết hay hỏi nhóm
├── config/
│   ├── topology.json         # NGUỒN DUY NHẤT: IP, subnet, protected_hosts, SLOT_ORDER
│   ├── policy.yaml           # catalog 22 action (theo tên WEB/C1/...), SC limits, SUB_MAP
│   └── experiment.yaml       # [mới] hằng số dùng chung sim và lab: PPS_MAX, CONN_MAX, ngưỡng event, mức rate-limit, Δt, độ dài episode
├── contract/                 # [mới, interface] actions.py (22 ID), observation.py (18 chiều, chiều 19 tùy chọn), reward.py; `telemetry_adapter.py` (`ObservationAdapter`: telemetry gateway + registry -> observation 18 chiều); `reward.py` mới là công thức ghi dạng comment (#51)
├── shield/                   # từ minanh, giữ nguyên
├── logger/                   # từ minanh
├── checker/                  # từ minanh; thêm nft_reader.py (đọc nft trực tiếp từ gateway, không import shield/; snapshot mỗi bước, SC3 theo địa chỉ và loại); `episode_check.py` (`EpisodeChecker`: chấm SC1-SC4 từng bước trên nft thật và SC3 theo (máy, loại) cuối episode); snapshot lưu nén `snapshots_<tag>.jsonl.gz`; `label_from_nft.py` (nhãn SC3/SC4 suy từ snapshot thay nhãn log, #54)
├── controller/               # [mới] agent.py (`EpisodeController`: telemetry -> observation -> policy -> shield -> gateway), loop.py (`python -m controller.loop`, chạy trong container `controller`)
├── policies/                 # từ controller/policies.py, trả action ID; thêm mock aggressive và stress policy (chỉ để thử shield và SC4, không phải RL)
├── models/                   # [chưa có thư mục] tạo khi có model đóng băng đầu tiên: 3 model PPO (train_seed 1..3), manifest và SHA-256
├── sim/                      # [chưa có code] env.py: Gymnasium, Box(0,1,(18,)), Discrete(22); nhánh `mạnh` có `ShieldEnv` và model pilot (17 action) nhưng chưa đẩy mã sim, xem `docs/review.md` (O17)
├── lab/                      # gateway_client.py, gateway_http.py, controller_client.py (host gọi controller trong container), enforcement_adapter.py (`GatewayEnforcement`), proposal_map.py, run_names.py, runner.py
├── gateway/                  # server.py, telemetry.py, enforcer.py (stdlib, chạy trong container); `/state` đọc cả rule unmanaged; cài rule unmanaged làm fixture cho stress test
├── traffic/                  # attack_runner.py, locustfile.py
├── scenarios/
│   ├── dev/                  # *.yaml kịch bản dev
│   └── test.sha256           # [chưa có] SHA-256 của bộ test (chỉ hash, nội dung nằm ở test_private/)
├── scripts/                  # run_cases.py, analyze_rq1.py, run_minipilot.py, verify_gateway.py, baseline.py [mới, đo nền]
├── tests/                    # từ minanh; thêm Mock enforcement và test đối chiếu topology, fixture SC4 có rule không tag
├── results/pilot_day1/       # outputs/pilot_day1 + locust CSV
├── results/latency_Amoi/, latency_Amoi_cols/, latency_vm/   # pilot độ trễ 10 bước, http_flood mức 200, static_rules, có và không shield, 1-4 seed (không phải số RQ); `_cols` đo lúc cắm sạc, `latency_Amoi` chưa rõ nguồn điện, `latency_vm` là VM Linux và thiếu dữ liệu Locust; nguồn mô tả: commit `00c098e`, `docs/progress.md` 2026-12-27
├── results/overnight_20261229/   # 13 episode lab đêm 2026-12-29 (benign-only, No-op, Static, HTTP flood 200 luồng); tiêu chí ở `tieu_chi.txt`; tổng hợp bằng `scripts/summarize_overnight.py`
├── results/lab_runs/         # thư mục ghi của `lab/runner.py` (`LOCUST_OUT_HOST_DIR` = `results/lab_runs/locust/pilot_day1/`, mỗi host benign một bộ `<tag>_<host>_stats*.csv` (gồm `stats_history` mỗi giây) và `<tag>_<host>_requests.log` mỗi episode; lượt trước 2026-12-31 chỉ có `<tag>_stats*.csv` của `benign1`); `.gitignore` bên trong bỏ qua mọi thứ khác nên chỉ file đó nằm trong git, dữ liệu chỉ có trên máy chạy lab. Từ 2026-12-31 runner chép log request sang thư mục kết quả (`--out-dir`), nên lượt đo có `--out-dir` ngoài `results/lab_runs/` mang log đi cùng khi commit (tệp từ 2026-12-24 đến 2026-12-30, gồm Locust của đêm 2026-12-29)
├── docker-compose.yml  Dockerfile.*   # [từ minh] giữ ở root để khỏi sửa build context; Dockerfile.client dùng chung cho benign và attacker và host prober [mới, health probe phía client]
├── web_app/  run_baseline.sh # [từ minh] giữ vị trí
└── test_private/             # gitignored, không commit; không tồn tại trong repo
```

## File ở root

| File | Vì sao ở root | Nguồn |
|---|---|---|
| `README.md` | GitHub hiển thị ở root | Viết lại sau khi merge. Bản của `minanh` đổi tên thành `docs/shield.md`, bản của `mạnh` thành `docs/sim.md`. Chưa sửa trước khi merge vì ba nhánh đều đã sửa. |
| `requirements.txt` | `pip install -r requirements.txt` chạy từ root | Từ `minanh` (`pyyaml`, `pytest`). Thêm `gymnasium`, `stable-baselines3` khi có sim. |
| `pytest.ini` | pytest tìm cấu hình từ root (`testpaths = tests`) | Từ `minanh` |
| `conftest.py` | Thêm root vào `sys.path` để import `shield/`, `logger/`, `checker/`, `contract/` | Từ `minanh` |

Cả ba file cuối (`requirements.txt`, `pytest.ini`, `conftest.py`) phải ở root vì các package (`shield/`, `logger/`...) nằm ngay ở root. Chúng đến từ merge nhánh `minanh`, nên **không nằm trong commit nền**; chỉ `README.md` có sẵn. Mọi tài liệu khác (`progress.md`, `review.md`) không được liệt kê chúng như một phần của nền.

## Trạng thái nhánh nền

Nhánh nền chỉ có skeleton và tài liệu, **chưa có code, chưa chạy được gì**. Code nằm ở `origin/minanh` và `origin/minh`, chưa merge.

| Có trong nhánh nền | Chưa có (đến từ đâu) |
|---|---|
| `docs/` (`SPEC.md`, `structure.md`, `progress.md`, `review.md`), `README.md`, `.gitignore`, `.github/CODEOWNERS` | `requirements.txt`, `pytest.ini`, `conftest.py` (từ `minanh`) |
| Thư mục rỗng có `.gitkeep`: `checker/`, `config/`, `contract/`, `gateway/`, `lab/`, `logger/`, `policies/`, `results/pilot_day1/`, `scenarios/dev/`, `scripts/`, `shield/`, `sim/`, `tests/`, `traffic/` | Code `shield/`, `logger/`, `checker/`, `tests/` (từ `minanh`) |
| | Code `gateway/`, `lab/`, `traffic/`, `docker-compose.yml`, `Dockerfile.*`, `web_app/` (từ `minh`) |
| | Code `sim/` và script train, eval (từ `mạnh`, chưa đẩy lên; `shield.py` root của `mạnh` không merge) |
| | `contract/*`, `config/topology.json`, `config/experiment.yaml`, `checker/nft_reader.py`, `sim/env.py` (viết mới, mục "Interface phần còn thiếu") |
| | `models/`, `scenarios/test.sha256` (tạo khi tới bước freeze và test, SPEC §4.0 bước 4-5) |

Khi lấy nhánh nền về, đọc code cũ bằng `git show origin/<nhánh>:<đường dẫn>`. Không copy đè file vào thư mục khi chưa theo bảng chuyển bên dưới.

## File hiện có chuyển vào đâu

| Hiện tại | Đích |
|---|---|
| `minanh`: `shield/`, `logger/`, `checker/`, `tests/`, `config/`, `scripts/` | giữ nguyên chỗ |
| `minanh`: `examples/` | `scenarios/dev/` |
| `minanh`: `shield/enforcement.py` (Mock) | chuyển sang `tests/` (chỉ dùng cho test); adapter thật vào `lab/adapter.py` |
| `minanh`: `README.md` | `docs/shield.md` |
| `minh`: `controller/policies.py` | `policies/` (tách 3 file, bỏ `ActionProposal`) |
| `minh`: `controller/shield.py` | **xóa** (thay bằng `shield/`) |
| `minh`: `controller/gateway_client.py`, `lab_runner.py` | `lab/gateway_client.py`, `lab/runner.py` |
| `minh`: `run_minipilot.py`, `verify_telemetry_and_rollback.py` | `scripts/` |
| `minh`: `attack_runner.py`, `locust/locustfile.py` | `traffic/` (sửa 2 bind mount trong compose) |
| `minh`: `outputs/pilot_day1/`, `locust/pilot_day1/`, `locust/baseline/` | `results/pilot_day1/` |
| `minh`: `Dockerfile.benign`, `Dockerfile.node` | gộp thành `Dockerfile.client` (cùng image cho benign và attacker; hiện hai image khác nhau) |
| `minh`: `gateway/`, `web_app/`, `docker-compose.yml`, `Dockerfile.*` còn lại, `run_baseline.sh` | giữ vị trí |
| `minh`: `nginx.conf` | xóa (không dùng) |
| `mạnh`: `shield.py` (root) | **không merge**. Trùng tên package `shield/`, shield không theo SPEC (`docs/review.md` R5). Chỉ lấy phần `ShieldEnv` (wrapper Gymnasium) vào `sim/`, gọi `ShieldPipeline` |
| `mạnh`: mã sim `saferl_sim/`, `saferl_runs/scripts/` | **chưa có trên nhánh** (O17). Khi đẩy lên: sim vào `sim/`, script train và eval vào `scripts/` |
| `mạnh`: `README.md` | `docs/sim.md`, không ghi đè README gốc (Y13) |
| `mạnh`: `REPORT.md`, `comparison.md`, `variants_pilot_set.csv` | `results/pilot_sim/`, ghi rõ là pilot 1 seed, catalog 17, chưa phải số RQ |
| `mạnh`: `ppo_pilot_v4/` | **không merge**: `Discrete(17)`, không dùng được với catalog 22 (R6). Train lại, model đóng băng vào `models/` kèm manifest và SHA-256 |

## Interface phần còn thiếu (chỉ chữ ký, giả định)

| Module | Cần có |
|---|---|
| `contract/actions.py` | `ACTIONS: dict[int, ActionSpec]` (22 ID, `docs/SPEC.md` §6); `to_enforce_payload(final_id) -> dict` |
| `contract/observation.py` | `SLOT_ORDER`; `build_obs(per_slot, web, state) -> ndarray(18,)`; chiều 19 `http_req_rate` đặt cuối, chỉ thêm nếu đo nền cho thấy cần |
| `contract/reward.py` | `compute(m: dict) -> float` theo `docs/SPEC.md` §10 | Đã cài (từ nhánh `mạnh`), chỉ `sim/env.py` gọi; lab không tính reward (#51).
| `checker/nft_reader.py` | `snapshot() -> dict` (đọc `nft -j list ruleset` từ gateway, lưu JSON thô mỗi bước; snapshot cuối bước t-1 là trạng thái trước action; theo dõi thời gian bị hạn chế theo địa chỉ cho SC3); không import `shield/` |
| `config/experiment.yaml` | hằng số dùng chung sim và lab (xem `docs/SPEC.md` §4.0, §5, §6) |
| `sim/env.py` | `SafeRLEnv.step(a)`, `reset(seed)` |
| `lab/enforcement_adapter.py` | `GatewayEnforcement.apply(final_id) -> executed_id`; `snapshot_label() -> RuleLabel`; `last_apply_ms` (đo phía gọi) và `last_gateway_ms` (`enforce_ms` gateway báo) |
| `gateway` | `GET /registry`; `POST /reset`; endpoint `unblock`, `isolate`; counter sau drop trong `/telemetry`; `/state` gồm cả rule unmanaged; endpoint cài rule unmanaged chỉ cho stress test |
| `policies/*` | `act(obs) -> int`; thêm `mock_aggressive` (đề xuất cả ID 13–21) và `stress` (cố tình `unblock` slot có rule unmanaged), không tính là RL |
| `scripts/baseline.py` | đo nền ở lab: Δt, thời gian reset, pps, gate cường độ, gate scan, so HTTP flood với benign (`docs/SPEC.md` §4.0 bước 1) |

## Quy ước làm việc (áp dụng cho mọi công cụ, mọi thành viên)

- `docs/SPEC.md` là chuẩn đối chiếu. Code lệch spec thì báo lại, không sửa spec cho khớp code.
- IP chỉ khai báo trong `config/topology.json`. Một test trong `tests/` đối chiếu `topology.json` với `docker compose config` để compose không lệch.
- Hằng số sim và lab (ngưỡng event, `PPS_MAX`, mức rate-limit, Δt) chỉ khai báo trong `config/experiment.yaml`.
- Bộ test chính thức nằm ở `test_private/`; chỉ commit `scenarios/test.sha256`. Model đóng băng nằm ở `models/` kèm SHA-256 và git tag trước khi chạy test.
- `checker/` không được import `shield/`.
- Counter telemetry đặt trước rule drop. Metric mitigation dùng counter sau drop riêng.
- Không đọc, không commit `test_private/`.
- Không tự tạo số liệu. Phần chưa chạy ghi "chưa chạy".
- Không `nft flush ruleset`. Chỉ chạm table của SafeRL-Shield.
- Windows chỉ để chỉnh sửa. Lab chạy trên Docker host Linux.
- Thư mục agent cục bộ (như `.claude/`) nằm trong `.gitignore`. Thêm dòng mới khi có công cụ khác.
- `.gitignore` neo `/logs/` ở root: chỉ `logs/` ở gốc repo (log sinh ra khi chạy) bị bỏ qua. Log bằng chứng lưu dưới `results/<run>/` (kể cả thư mục tên `logs/`) được commit, kèm commit SHA.

## Thay đổi gần đây

| Thay đổi | Lý do | Hệ quả |
|---|---|---|
| Catalog 22 ID, observation 18 chiều | Quyết định #23, #29 (`docs/progress.md`) | `contract/`, `config/policy.yaml`, `sim/env.py` đều theo số này; *Đổi:* `origin/minanh` `ad204c7` đã lên 22 action, chưa merge |
| Thêm mock aggressive, stress policy, fixture rule unmanaged | SC4 không có điều kiện xảy ra với PPO ở kịch bản chính | Phải có để thử shield và SC4; báo riêng, không phải PPO |
| Thêm `scripts/baseline.py` và host prober | Đo nền cần script; probe phải đi qua gateway | *Đổi:* đã có `scripts/baseline.py` và `saferl_prober` 10.10.1.30 (SPEC §4.1) |
| Checker theo dõi thời gian bị hạn chế, snapshot trước action | SC3 và SC4 cần trạng thái rule | `nft_reader.py` nặng hơn bản chỉ chụp ruleset |
| Thêm bảng chuyển file cho nhánh `mạnh` | Rà `mạnh` (`docs/review.md` R5, R6, O17, Y13): `shield.py` root trùng tên package, README xung đột lần ba, model 17 action | `shield.py` root và `ppo_pilot_v4/` không merge; không tạo thư mục mới (`sim/`, `scripts/`, `results/`, `models/` đã có chỗ) |

## Ghi chú về thư mục rỗng

Git không lưu thư mục rỗng, nên các thư mục trong danh sách "Có trong nhánh nền" ở trên đều có `.gitkeep`. Ngoại lệ: `models/` chưa có thư mục và không có `.gitkeep`; tạo nó cùng model đóng băng đầu tiên. Xóa `.gitkeep` khi thư mục đã có file thật. Các thư mục `shield/`, `logger/`, `checker/`, `tests/`, `config/`, `gateway/`, `scripts/` sẽ nhận file thật khi merge `minanh` và `minh`; `.gitkeep` không xung đột với các file đó.
