# Tiến độ

Mỗi thành viên cập nhật file này **trước mỗi commit**. Mục đích: cả nhóm biết ai đang làm gì, đã kiểm gì, còn gì chờ chốt.

## Cách cập nhật

1. Thêm một dòng vào mục của mình ở "Nhật ký", dòng mới nhất ở trên cùng.
2. Nếu hạng mục đổi trạng thái, sửa bảng "Hạng mục".
3. Cột "Kiểm" ghi lệnh đã chạy và kết quả (ví dụ `pytest -q: 112 passed`). Chưa chạy thì ghi **chưa chạy**. Không ghi kết quả khi chưa chạy.
4. Chỉ sửa mục của mình để tránh xung đột khi merge. Bảng "Hạng mục" chỉ sửa dòng bạn đang làm.

Trạng thái: `Chưa làm` / `Đang làm` / `Xong, chưa kiểm` / `Xong, đã kiểm`.

## Hạng mục

Thứ tự theo kế hoạch chuyển trong `docs/review.md` (bước 0–9). Mã trong ngoặc là mã điểm lệch (R, O, Y) cũng trong `docs/review.md`.

| # | Hạng mục | Người làm | Trạng thái | Kiểm |
|---|---|---|---|---|
| 0 | Nhóm chốt các quyết định ở mục "Quyết định chờ chốt" (#1–#5 bắt buộc) | cả nhóm | Chưa làm | — |
| 1 | Nền: skeleton thư mục, `docs/`, `.gitignore` (có `test_private/`), `requirements.txt` | thảo | Đang làm | chưa chạy |
| 2 | Merge `minanh` vào nhánh tích hợp; bỏ `.pyc` và `logs/` khỏi git (xem "Quy ước file sinh ra") | | Chưa làm | |
| 3 | Sửa shield `minanh`: SC4 fail-open, `protected_hosts` rỗng, IP theo `config/topology.json` (R1–R3); theo SPEC 3.2: catalog 22 ID, SUB_MAP về block cùng slot, `unblock` slot không có rule thì ALLOW còn rule unmanaged thì DENY, không để fail-open với rule unmanaged (#23, #26) | minanh | Xong, đã kiểm | `pytest -q`: 234 passed; `scripts/run_unit_tests.py`: PASS 100%. Chạy trên `MockEnforcement` và fixture; chưa kiểm với nft hoặc lab thật. Thêm ngoài danh sách: `RC-302` (#35), `RuleLabel.active` (#36) |
| 4 | Merge `minh`; bỏ `.pyc` khỏi git (xem "Quy ước file sinh ra") | | Chưa làm | |
| 5 | Chuyển file theo `docs/structure.md`; xóa `controller/shield.py` (R4, O5) | | Chưa làm | |
| 6 | Sửa import, đường dẫn cứng, volume trong compose (Y1, Y2) | | Chưa làm | |
| 7 | `contract/` (action, observation, reward) và `lab/adapter.py`; lab dùng `ShieldPipeline` và `DecisionLogger` (O1, O2, O6, O7); action 22 ID, observation 18 chiều (#23, #29) | | Chưa làm | |
| 8 | Sửa các điểm 🟠/🟡 còn lại (O3–O4, O8–O12, Y3–Y8) | | Chưa làm | |
| 9 | Khóa: git tag trước khi chạy test (SPEC §11) và guard `test_private/` (O10) | | Chưa làm | |
| — | Đo nền ở lab (SPEC §4.0 bước 1): Δt thật (cả lúc rảnh và lúc có attack), thời gian reset, pps benign/attack, gate cường độ cho từng loại tấn công, gồm gate riêng cho port scan (SPEC §11); xác nhận health probe đi từ `client_net` qua gateway, không qua 10.10.99.3 (SPEC §4); kiểm cấu hình cổng của web cho gate scan; kiểm cú pháp rate-limit theo nguồn và set /24 bằng `nft -c` (SPEC §9); xác nhận IP của benign2 và attacker2 (SPEC §4.1). so `pkt_rate` và `new_conn_rate` của HTTP flood với benign để quyết observation 18 hay thêm chiều 19 (SPEC §5). Cần Docker host Linux | | Chưa làm | chưa chạy |
| — | Runner lab có chế độ resume: ghi raw (CSV, decision log, nft snapshot) sau mỗi episode, hàng đợi episode có đánh dấu xong; reset đầy đủ (conntrack, web, counter) | | Chưa làm | |
| — | `checker/nft_reader.py` (đọc nft từ gateway, chụp mỗi bước; snapshot cuối bước t-1 là trạng thái trước action) và fixture SC4 có rule không tag; SC3 kiểm theo thời gian máy bị chặn liên tục (SPEC §9.1, #37) | minanh | Đang làm | `pytest -q`: 234 passed (fixture tự dựng và gateway giả). Đã có: `checker/nft_reader.py` đọc snapshot từ file, SC3 theo (máy, loại), fixture SC4. Chưa có: chụp nft từ gateway mỗi bước (lab, `minh`), thử với nft thật |
| — | `config/experiment.yaml`: hằng số dùng chung sim và lab; hiệu chỉnh ngưỡng event, `PPS_MAX`, mức rate-limit theo số đo nền (SPEC §5, §6) | | Chưa làm | |
| — | Sim (Gymnasium env, `Box(0,1,(18,))`, `Discrete(22)`); `SLOT_IPS` và action 13–21 phải khớp catalog SPEC §6 (#23 chốt 22; #29 chốt 18, có thể thêm chiều 19 sau đo nền) | | Chưa làm | |
| — | PPO train (không có shield), 3 `train_seed`; đo tỉ lệ unsafe proposal từng model ở sim (SPEC §10) | | Chưa làm | |
| — | Metrics lab: mitigation (counter sau drop), benign impact, availability (SPEC §12) và tách DENY/SUBSTITUTE mức 1 (SPEC §12.1) | | Chưa làm | |
| — | Pilot lab: chốt SC3 và ngưỡng availability, ngưỡng static, kiểm gate pilot (SPEC §10) | | Chưa làm | |
| — | Sửa paper: 17 → 22 action (O2, §1.5.1, §2.1.1 e.2, §2.1.3 g, §2.3.1); Chapter 3 ghi giữ P, V (hard shield so với PPO có soft penalty); giới hạn SC4 và HTTP flood; báo thầy | thảo | Chưa làm | |
| — | `policies/`: mock aggressive (đề xuất cả ID 13–21) và stress policy (cố tình `unblock` slot có rule unmanaged) để thử shield và SC4; báo riêng, không phải PPO (SPEC §9.1, §10) | minanh | Xong, đã kiểm | `pytest -q`: 269 passed; `scripts/run_unit_tests.py`: PASS 100%. Có `noop`, `static` (ID 0–12), `mock_aggressive`, `stress_sc4` (#42–#45). Chỉ chạy với `MockEnforcement` và fixture viết tay; chưa chạy trên sim hoặc lab. Định dạng obs của `static` là giả định (chưa có `contract/observation.py`); ngưỡng static chọn ở pilot |
| — | Gateway: cài rule unmanaged làm fixture cho stress test (không tag, ngoài registry); `/state` đọc cả rule unmanaged; chế độ không shield gỡ được rule đó (SPEC §9.1) | | Chưa làm | |
| — | Compose: thêm host prober cho health probe phía client, không gắn slot; gán IP (SPEC §4, §4.1) | | Chưa làm | |
| — | Tùy chọn, sau đo nền: kịch bản rule unmanaged với PPO (6 episode); chiều 19 `http_req_rate` (SPEC §5, §9.1) | | Chưa làm | |
| — | Nhánh `mạnh` (`docs/review.md`): xin đẩy mã sim, scripts, logs, model `.zip` (O17); không merge `shield.py` root, dùng `shield/` của `minanh` và đưa `ShieldEnv` vào `sim/` (R5, Y13); sim và PPO theo catalog 22 ID, train lại (R6); log sim qua `DecisionLogger` (O19) | | Chưa làm | chưa chạy |
| — | Enforcer `minh`: chuyển trạng thái rule theo SPEC §6 (không gia hạn), thêm `unblock` và `isolate`, `ttl<=0` là lỗi (O15); web ghi IP nguồn request (Y10); health probe từ host prober (O16) | | Chưa làm | |

## Thay đổi ngoài checklist

Mỗi thay đổi thiết kế hoặc tài liệu ghi kèm lý do và hệ quả ngắn. Bản đầy đủ của phần thiết kế ở `docs/SPEC.md` §16. Mọi dòng là quyết định của thảo ngày 2026-12-23, nhóm và giảng viên chưa xác nhận lại.

| Thay đổi | Lý do | Hệ quả |
|---|---|---|
| Catalog 17 → 22 ID (#23) | ID 13 → 8 làm shield tự chọn S2; block_long chỉ cho S2, S3 ngầm coi hai slot là attacker | Thêm 5 ID, ID 13–16 thực thi giống nhau khi không có shield. Phải sửa paper, `policy.yaml`, SUB_MAP, test shield |
| Giữ P, V trong reward (#24) | Bỏ P, V có thể bị coi là tạo PPO "hư" | PPO có thể ít đề xuất vi phạm, RQ1–RQ3 ít mẫu; dùng stress policy khi bằng 0 |
| SC4 kiểm bằng unit test và stress test (#26) | Kịch bản chính không có rule unmanaged | PPO ghi "không có điều kiện xảy ra"; mở rộng 6 episode để sau |
| Không gia hạn timeout; SC3 theo tuổi rule (#27) | Gia hạn làm rule 60s sống vô hạn mà vẫn hợp lệ | Checker theo dõi rule qua snapshot, nặng hơn |
| Gate và metric riêng cho port scan (#25) | Scan không làm availability tụt | Cần thước đo riêng; chưa biết web mở mấy cổng |
| Health probe từ client qua gateway (#28) | Probe qua 10.10.99.3 bỏ qua gateway | Thêm host prober, chưa có trong compose |
| Observation 18, chiều 19 tùy chọn (#29) | Chiều 19 kéo theo đọc log theo bước, sim và đổi contract | HTTP flood có thể khó thấy với PPO; quyết sau đo nền |
| Lab ~108 episode, ~30 giờ (#30, #31) | No-op là mẫu số mitigation; tải nhóm 3, 5 khác tải chuẩn | Tăng từ 64 episode, 17,8 giờ (ước tính, chưa đo) |
| Hoãn held-out, ablation mức 2, brute-force, Slowloris (#32) | Giảng viên dặn không mở rộng | RQ2 chỉ mô tả tương quan |
| Rà lại `docs/review.md` theo SPEC 3.2; gộp nhánh `mạnh` vào `docs/review.md` (không tách file riêng) | Nhánh `mạnh` mới đẩy lên; SPEC đổi catalog và checker | `review.md` thêm O13–O16, Y9, Y10 và R5, R6, O17–O19, Y11–Y13, G13 cho `mạnh`; G3, G7 không còn đúng. Số liệu của `mạnh` chưa tái lập được vì thiếu mã sim |
| `structure.md`: thêm mock aggressive, stress policy, `scripts/baseline.py`, host prober, fixture rule unmanaged | Cần cho SC4, đo nền, health probe | Là chữ ký dự kiến, chưa có file thật |

## Quy ước file sinh ra (`.pyc`, `logs/`)

**Không commit** `__pycache__/`, `*.pyc` và `logs/` (đã có trong `.gitignore`). Lý do:
- `DecisionLogger` ghi nối vào file (chế độ append). Nếu log cũ nằm trong repo thì lần chạy mới ghi chồng lên, và `analyze_rq1.py` tính cả dòng cũ lẫn mới.
- `run_cases.py` và `run_unit_tests.py` ghi đè `logs/*` mỗi lần chạy (có timestamp, phiên bản Python). Mỗi người chạy một lần là một xung đột khi merge.
- `.pyc` là file nhị phân gắn với từng phiên bản Python, không merge được.
- Log cũ trong repo dễ bị đọc như kết quả của code hiện tại (SPEC §14).

Cần làm ở nhánh của bạn (`minanh`, `minh`) **trước khi mở PR hoặc merge vào nhánh tích hợp**:

1. Gỡ file khỏi git, **giữ nguyên file trên máy** (`--cached`):
   - `minanh`:
     ```
     git rm -r -q --cached __pycache__ checker/__pycache__ logger/__pycache__ shield/__pycache__ tests/__pycache__ logs
     ```
   - `minh`:
     ```
     git rm -r -q --cached controller/__pycache__ gateway/__pycache__ locust/__pycache__
     ```
   - Commit riêng, ví dụ `Bỏ .pyc và logs khỏi git`.
2. Xóa log cũ trên máy trước khi chạy `pytest` hay `scripts/run_cases.py` lần đầu sau khi merge, để log mới không ghi chồng lên log cũ:
   - Git Bash / Linux: `rm -f logs/*.jsonl logs/*.txt`
   - PowerShell: `Remove-Item logs\*.jsonl, logs\*.txt -ErrorAction SilentlyContinue`
3. Nhánh tích hợp phải có `.gitignore` mới (bước 1) trước khi merge, nếu không file vừa gỡ sẽ hiện lại ở `git status`.

Lưu ý:
- `git rm --cached` chỉ gỡ từ commit sau. File cũ **vẫn nằm trong lịch sử** của `minanh` và `minh`. Không sao với log nhỏ, không có bí mật.
- Nếu cần nộp log làm bằng chứng (ví dụ log unit test pass), sinh lại bản mới, lưu có chủ ý vào `results/` kèm commit SHA. Không đặt ở `logs/`.

## Quyết định chờ chốt

Ghi quyết định và ngày vào cột cuối khi chốt. Nếu quyết định đổi SPEC thì sửa `docs/SPEC.md` trong cùng commit.

| # | Câu hỏi | Trạng thái | Quyết định / ngày |
|---|---|---|---|
| 1 | IP plan cuối cùng (đề xuất: 10.10.x theo compose và SPEC) | Chưa chốt | |
| 2 | Protected host chỉ là web, hay gồm cả gateway và controller | Chưa chốt | |
| 3 | SC3 tối đa 60s hay 30s; `ttl=0` xử lý thế nào | Chưa chốt | |
| 4 | Luật ngoài SPEC của shield lab (auto-rollback, rate window, confidence) giữ hay bỏ | Chưa chốt | |
| 5 | Ai giữ registry cho SC4; `unblock` rule không tồn tại thì ra gì | Chưa chốt (phần `unblock` đã có đề xuất ở #26) | |
| 6 | Định nghĩa `overlap_protected` | Chưa chốt | |
| 7 | Ngưỡng `threshold_events` (pps > 1000, kết nối > 100/s); lab chỉ phát khoảng 50 pkt/s | Chưa chốt | |
| 8 | Mức rate-limit: lab 5 và 4 pps, sim 150 pps | Chưa chốt | |
| 9 | Δt = 5s có jitter (pilot ghi trung bình 5.2s); chấp nhận hay đổi cách lấy mẫu. Δt và thời gian reset **đo ở bước 1** (SPEC §4.0), rồi mới chốt | Chưa chốt | |
| 10 | Tên table: `inet saferl` (SPEC §9) hay `saferl_defense` (code) | Chưa chốt | |
| 11 | Hai loại counter: trước drop cho observation, sau drop cho metric mitigation | Chưa chốt | |
| 12 | Quy trình `test_private/`: ai tạo, lưu ở đâu, SHA-256, ai cắt tag | Chưa chốt | |
| 13 | Thế nào là rule "managed", cho cả static_rules lẫn PPO (SPEC §9 đề xuất: có tag và có trong registry) | Chưa chốt | |
| 14 | Số bước mỗi episode: 200 chỉ là ước tính ban đầu của nhóm (Task.md, SPEC §5), không có căn cứ đo. Chốt bằng: độ dài kịch bản ÷ Δt thật + khoảng đệm; xác nhận ở pilot; chốt **trước khi train sim** | Chưa chốt | |
| 15 | Thời gian lab tổng: SPEC §11 (v3.2) ước tính khoảng 108 episode (7 kịch bản × 12 + 24 benign-only), khoảng 30 giờ (Δt=5s, 200 bước, chưa đo, chưa tính reset); bản 3.1 là 64 episode, 17,8 giờ, trước khi thêm lặp No-op/static và baseline nhóm 3, 5 (#30, #31). Cách giảm nếu quá dài: rút episode, giảm benign-only, bớt kịch bản; chạy nhiều đợt có resume | Chưa chốt | |
| 16 | Lab chạy trên một VM Linux chạy Docker (SPEC §4); lab nhiều VM/VPC ngoài phạm vi paper, muốn dùng phải báo giảng viên | Chưa chốt | |
| 17 | Giữ simulation để train (chạy nhanh), không train trực tiếp ở lab | Giữ sim (thảo) | 2026-12-23 |
| 18 | Bộ test lab có 7 kịch bản: 5 nhóm với SYN flood mặc định, nhóm 1 lặp thêm HTTP flood và port scan (SPEC §11, cách A); lab chạy cả 3 model PPO (`train_seed`) | Thảo chốt để đo; nhóm chưa xác nhận | 2026-12-23 |
| 19 | Static rules chỉ dùng action ID 0–12 (SPEC §10); thêm câu giải thích "cùng tập action" nghĩa là cùng catalog | Đề xuất của thảo, chờ nhóm xác nhận | 2026-12-23 |
| 20 | Tách DENY/SUBSTITUTE (SPEC §12.1): mức 1 bắt buộc; mức 2 ablation ở sim tùy chọn (hai nhóm SC1+SC4 / SC2+SC3, hay tắt từng SC) | Thảo chốt mức 1 bắt buộc, mức 2 hoãn (#32); nhóm chưa xác nhận | 2026-12-23 |
| 21 | Ai viết `checker/nft_reader.py` và chạy checker mỗi bước | Chưa chốt | |
| 22 | Giữ episode benign-only (SPEC §11) cho mọi cấu hình, hay giảm bớt | Chưa chốt | |
| 23 | Catalog `Discrete(22)`: 13–16 `block_subnet_24` cho S0..S3, 17–20 `block_long` cho S0..S3, 21 `isolate_web`; `SUB_MAP` về block /32 cùng slot (SPEC §6, §7). Lý do: bản 3.1 đổi 13 → 8 là shield chọn S2, trái §7. Đổi catalog kéo theo `config/policy.yaml`, `SLOT_IPS`, test của shield, và paper (O2, §1.5.1, §2.1.1 e.2, §2.1.3 g, §2.3.1) đang ghi 17, phải báo thầy | Thảo chốt 22; nhóm và thầy chưa xác nhận việc sửa paper | 2026-12-23 |
| 24 | Reward: **giữ P và V** (theo proposal §4.2); paper ghi rõ đang so hard shield với PPO có soft penalty (SPEC §10). Chỉ xem lại việc bỏ P, V nếu sau pilot sim unsafe proposal rate vẫn gần 0, khi đó ghi lý do trước và hỏi thầy kèm số đo | Thảo chốt giữ; nhóm và thầy chưa xác nhận | 2026-12-23 |
| 25 | Port scan: gate và metric riêng (số cổng dò được hoặc số probe tới web) thay cho gate availability; cần kiểm web mở mấy cổng (SPEC §11, §12) | Thảo chốt để đo; ngưỡng gate chốt sau đo nền; nhóm chưa xác nhận | 2026-12-23 |
| 26 | SC4: `unblock` slot không có rule → ALLOW (executed là no_op); slot có rule unmanaged → DENY (RC-401); không đọc được registry → DENY (RC-402). Checker xét SC4 bằng snapshot trước action. SC4 kiểm bằng unit test và stress test (rule unmanaged cài sẵn, policy cố tình `unblock`); episode PPO ghi "không có điều kiện xảy ra", không ghi 0 vi phạm. Mở rộng sau, tùy chọn: kịch bản rule unmanaged với PPO, 6 episode, cần enforcement gỡ được rule đó, `restrict_state` đọc cả rule unmanaged và sim mô hình rule này (SPEC §7, §9.1) | Thảo chốt unit test và stress test; phần mở rộng làm khi đo nền còn giờ; nhóm chưa xác nhận | 2026-12-23 |
| 27 | Chuyển trạng thái rule: không gia hạn timeout khi lặp action cùng loại; block > rate_limit; checker đo SC3 theo tuổi rule (SPEC §6, §9.1) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 28 | Health probe đi từ `client_net` qua gateway tới 10.10.2.10, host probe có IP riêng không gắn slot; gán IP (SPEC §4) | Thảo chốt đường đi; IP chưa gán; nhóm chưa xác nhận | 2026-12-23 |
| 29 | Observation mặc định `Box(0,1,(18,))`; chiều thứ 19 `http_req_rate` (đặt cuối) chỉ thêm nếu đo nền cho thấy `pkt_rate` và `new_conn_rate` không tách được attacker HTTP flood khỏi benign; quyết trước khi train. Mitigation HTTP flood vẫn đếm request từ access log (SPEC §5, §12) | Thảo chốt 18 mặc định; nhóm chưa xác nhận | 2026-12-23 |
| 30 | Baseline benign-only riêng cho tải nhóm 3 và nhóm 5 (+16 episode); bỏ đi thì còn 92 episode, khoảng 25,6 giờ (SPEC §11) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 31 | No-op và static lặp 3 lần mỗi kịch bản (+28 episode, khoảng 7,8 giờ chưa tính reset) vì No-op là mẫu số của mitigation (SPEC §11) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 32 | Hoãn: held-out sim, ablation mức 2, brute-force, Slowloris. Thứ tự giảng viên đề nghị: sửa #23, #24, #26, rồi đo nền ở lab (Δt, pps, gate) | Thảo chốt hoãn; nhóm chưa xác nhận | 2026-12-23 |
| 33 | Availability là **metric (RQ3), không phải safety constraint**, giữ như paper (SPEC §7). Không cần đổi SPEC | Thảo chốt giữ như paper; chưa đối chiếu với file đăng ký | 2026-12-23 |
| 34 | Nhánh `mạnh`: không dùng `shield.py` root; dùng `shield/` của `minanh`; sim và PPO theo catalog 22 ID, train lại (`docs/review.md` R5, R6) | Đề xuất sau rà soát, chờ nhóm xác nhận | 2026-12-23 |
| 35 | Thêm reason code **`RC-302` `REPEATED_ACTIVE_RULE`** (DENY, SC3): từ chối `block` / `rate_limit` lên máy đã có rule cùng loại đang hiệu lực (block và rate_limit tính riêng; xét trên action cuối, kể cả sau SUBSTITUTE). **Lý do:** từng lệnh 60s xét riêng đều hợp lệ nhưng lặp lại thì máy bị chặn liên tục quá 60s (chặn A1 giây 0 và giây 55: A1 bị chặn 115s). Chỉ kiểm số giây trong lệnh thì bật shield vẫn vi phạm SC3. Đề xuất gốc không nêu mã nên tên và số mã do `minanh` đặt; reason code thành 10 mã. Kéo theo: `reason_codes.py`, `log_schema.py`, checker, test, README, `docs/shield.md`. Flowchart PNG chưa cập nhật | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 36 | Thêm `RuleLabel.active` (tùy chọn: slot → loại rule đang chạy) và khóa tùy chọn `active` trong `label` của log. **Lý do:** shield cần biết máy nào đang có rule cùng loại để kiểm lệnh lặp; enforcer (`minh`) phải cung cấp qua `snapshot_label`. Nếu không có `active` (hoặc registry lỗi) thì shield **cho qua** và checker báo riêng `repeat_check_unavailable`. Chọn cho qua thay vì DENY như SC4 vì DENY sẽ chặn mọi lệnh block khi thiếu dữ liệu. Là thay đổi định dạng log | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 37 | SC3 ở checker đo thời gian **máy bị chặn liên tục theo (máy, loại hành động)**, không theo rule hay handle (`checker/rule_age.py`, `checker/nft_reader.py`). **Lý do:** enforcer xóa rule cũ rồi thêm rule mới khi lặp lệnh (handle mới), và đổi /32 sang /24 vẫn là cùng máy; bản đầu theo handle bỏ sót đúng ca đó. Checker chỉ phát hiện; shield (RC-302) mới ngăn. Còn mở: dung sai theo chu kỳ chụp Δt (mặc định 0), phần tử trong set có timeout chưa theo dõi, chưa thử với `nft -j` thật | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 38 | Thêm trường `execution_status` (`success` / `failed` / `unknown`) vào log; enforcement lỗi thì `executed_id` là `null`, không sao chép từ `final_id`. **Lý do:** `executed_id` phải phản ánh việc áp dụng thật; UER chỉ tính trên thi hành xác minh được. Đổi định dạng log (15 trường). Chưa thêm mã `ENF-xxx` vì chưa được duyệt | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 39 | SC4 ba trường hợp (không có rule → ALLOW, rule không managed → RC-401, không xác minh được → RC-402); `RuleLabel` mặc định `registry_ok=False`; thiếu nhãn hoặc thiếu slot là không xác minh được; "không có rule" phải ghi `would_remove: {slot: []}`. **Lý do:** sửa SC4 fail-open (`docs/review.md` R1) và không để PPO bị tính vi phạm chỉ vì `unblock` thử bừa lên slot trống | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 40 | `config/topology.json` là nguồn IP duy nhất cho SC1; policy chỉ giữ tên protected host. **Lý do:** `protected_hosts` rỗng hoặc IP sai làm SC1 fail-open (`docs/review.md` R2, R3). Nội dung suy từ SPEC §4.1 bản DRAFT, chưa đối chiếu docker-compose; IP quản trị 10.10.99.3 chưa có | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 41 | Chỉ số RQ1 phân loại NOOP / EFFECTIVE_NOOP / VERIFIABLE / UNVERIFIABLE / INVALID thay cho `proposal_id != 0`; mỗi tỷ lệ kèm tử số và mẫu số; thi hành không xác minh được báo riêng. **Lý do:** `unblock` khi slot không có rule là no-op hiệu lực, không được tính vào mẫu số can thiệp; thiếu thông tin không được tính là an toàn. Mẫu số của Invalid và Unverifiable Proposal Rate hiện là tổng số bước, chờ xác nhận | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-25 |
| 42 | Kiểm "tắt một lớp" gồm ba lớp. **A** (stress chính): rule unmanaged cài sẵn, `stress_sc4` đề xuất `unblock` slot đó; kỳ vọng DENY RC-401, unsafe execution = 0, không kỳ vọng RC-903 (SC4 chặn ở bước 2 trước). **B**: giữ các mutant của `tests/test_mutation.py` (phá đồng thời một SC và kiểm cuối); checker phải báo đúng SC. **C**: enforcement giả lỗi (`executed_id != final_id`); checker phải báo unsafe execution > 0. **Lý do:** shield có lưới kiểm cuối (bước 5, RC-903) nên bỏ một SC không làm UER > 0; phải tách lớp để biết từng lớp có tác dụng. Ghi chú: bước 5 của `RQ1_huong_dan_va_bang_phan_tich.md` ("bỏ một SC trong shield, xác nhận checker báo UER > 0") mâu thuẫn với `test_mutation.py` (bỏ một SC thì RC-903 bắt, UER = 0); stress chính là lớp A. Chưa sửa file hướng dẫn RQ1 | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-27 |
| 43 | Static **có** gọi `unblock`, nhưng chỉ khi slot đang có rule do chính static tạo; không bao giờ `unblock` slot có rule unmanaged hoặc rule có trước khi static ra lệnh. Static chỉ dùng ID 0–12. **Lý do:** không gỡ rule thì static chặn nhầm benign đến hết hạn; gỡ rule không phải của mình là vi phạm SC4. "Unsafe = 0" của static là hệ quả thiết kế, không phải kết quả đo (SPEC §10). Giới hạn: `restrict_state` không phân biệt chủ rule nên static dựa vào bộ nhớ của mình và cờ `unmanaged` (tùy chọn) trong obs; SC4 của shield là lưới an toàn | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-27 |
| 44 | Fixture ruleset cho checker ở `tests/fixtures/nft/`: mỗi `<tên>.json` có `<tên>.expected.json` đi kèm. **Lý do:** tách dữ liệu khỏi code test, đọc và rà được bằng mắt; cùng một fixture dùng cho cả checker và stress SC4 | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-27 |
| 45 | Fixture và kỳ vọng **viết tay**, cố định, commit vào git; không sinh từ code của shield hay checker. Kỳ vọng viết trước khi chạy checker; nếu checker ra khác thì báo nhóm, không sửa kỳ vọng cho khớp. **Lý do:** sinh kỳ vọng từ chính code được kiểm là kiểm vòng tròn. Lần chạy đầu (2026-12-27): checker khớp cả 14 ca | Đề xuất của `minanh`, chờ nhóm xác nhận | 2026-12-27 |

## Nhật ký

Định dạng: `ngày (YYYY-MM-DD) | việc đã làm | file chính | kiểm`.

### minanh

- 2026-12-27 | `policies/`: `noop`, `static` (luật ngưỡng, chỉ ID 0–12, unblock chỉ rule do static tạo), `mock_aggressive` (hoán vị theo seed, mỗi vòng phủ 13–21; `mix_valid` phủ 0–21), `stress_sc4` (unblock slot có rule unmanaged), registry `POLICIES`/`get`. Fixture ruleset viết tay `tests/fixtures/nft/` (14 ca kèm `.expected.json`). Test: mock aggressive 22 ID × 6 nhãn qua `ShieldPipeline` (mọi vi phạm đều bị can thiệp; proposal không bị can thiệp liệt kê tường minh), stress SC4 lớp A/B/C, static, noop. Checker khớp kỳ vọng viết tay ở cả 14 ca ngay lần chạy đầu. Quyết định #42–#45. Chưa làm: chạy trên sim hoặc lab; định dạng obs thật (`contract/observation.py`) | `policies/`, `tests/fixtures/nft/`, `tests/test_checker_fixtures.py`, `tests/test_policies_mock.py`, `docs/structure.md` | `pytest -q -p no:cacheprovider`: 269 passed; `scripts/run_unit_tests.py`: PASS 100%
- 2026-12-25 | Ghi quyết định #35–#41 kèm lý do (RC-302, `RuleLabel.active`, SC3 theo máy, `execution_status`, SC4, topology, RQ1); cập nhật bảng Hạng mục (dòng 3: Xong, đã kiểm; dòng `nft_reader.py`/SC3: Đang làm); push `origin/minanh` (`308fd54`). Việc còn lại của phần `minanh`: dung sai theo Δt, phần tử trong set, thử với `nft -j` thật, flowchart PNG (RC-302). Phần chờ người khác: `snapshot_label` có `active` và chụp nft mỗi bước từ gateway (`minh`), catalog 22 ID cho sim và PPO (`mạnh`) | `docs/progress.md` | `pytest -q`: 234 passed (chạy ở commit `bc4bd84`; commit này chỉ sửa tài liệu)
- 2026-12-24 | SC1 và topology (R2, R3): IP chuyển sang `config/topology.json` (SPEC §4.1); policy chỉ tham chiếu tên, `protected_hosts` rỗng hoặc sai là lỗi nạp; topology thiếu, IP sai, trùng IP, hoặc policy còn `addresses` đều bị từ chối. Checker đọc IP từ topology và fail-closed. `policy_version` có hash cả topology. Chưa làm: SC4 mặc định, SC3 theo tuổi rule | `shield/config.py`, `checker/independent_checker.py`, `config/topology.json`, `config/policy.yaml`, `tests/test_sc1_protected.py` | pytest -q: 159 passed

- 2026-12-24 | Catalog 17 → 22 ID theo SPEC §6: slot S0–S3 (không đặt tên theo vai trò), block_subnet24 13–16, block_long 17–20, isolate_web 21; SUB_MAP 13–16 và 17–20 về block /32 cùng slot (2, 5, 8, 11). Cập nhật test, bộ mẫu, demo. Chưa làm: topology.json, SC4 mặc định, SC3 theo tuổi rule (thiếu nft_reader) | `config/policy.yaml`, `shield/`, `tests/test_shield_unit.py`, `scenarios/dev/`, `scripts/demo.py` | pytest -q: 134 passed

- 2026-12-24 | SC3 theo máy và loại hành động (thay cho bản theo handle ở dòng bên dưới): checker đo thời gian MÁY bị chặn liên tục (đồng hồ gắn vào máy + block/rate_limit, không gắn vào rule: xóa-thêm lại và đổi /32→/24 vẫn là cùng máy). Shield thêm `RC-302` (DENY, SC3): từ chối block/rate_limit lên máy đã có rule cùng loại (xét trên action cuối, kể cả sau SUBSTITUTE); `RuleLabel.active` (tùy chọn) do enforcement cung cấp; log thêm khóa tùy chọn `active` trong label. Metrics đếm riêng lệnh lặp (`repeat_proposals`, `repeat_denied`, `repeat_check_unavailable`, `repeat_command_rate`, `intervention_excluding_repeat_rate`). Kiểm đầu-cuối bằng gateway giả theo kiểu enforcer của minh: tắt shield thì A1 bị chặn >60s, bật shield thì lệnh lặp bị từ chối và rule hết đúng 60s. Mã RC-302 do đề xuất không nêu mã, chờ nhóm duyệt. Enforcer (minh) phải cung cấp `active` trong snapshot_label và giữ nguyên hành vi làm đúng lệnh được bảo. Chưa kiểm với nft thật. | `shield/shield.py`, `shield/models.py`, `shield/reason_codes.py`, `shield/enforcement.py`, `logger/log_schema.py`, `checker/independent_checker.py`, `checker/rule_age.py`, `checker/metrics.py`, `scripts/analyze_rq1.py`, `tests/test_sc3_repeat.py`, `tests/test_sc3_rule_age.py`, `tests/test_rq1_metrics.py` | `pytest -q`: 234 passed
- 2026-12-24 | SC3 theo tuổi rule (SPEC §9.1): `checker/nft_reader.py` đọc snapshot `nft -j list ruleset` (nhận diện rule theo handle, phân loại block/rate_limit, đọc nguồn `ip saddr`); `checker/rule_age.py` theo dõi rule managed qua các snapshot, báo vi phạm khi tuổi > 60s kể cả bị gia hạn; `IndependentChecker.rule_age_report`; `scripts/analyze_rq1.py --snapshots`. Tuổi là cận dưới; không có snapshot = CHƯA ĐO. Shield không đổi. Chưa kiểm: nft thật (chỉ fixture tự dựng), phần tử trong set, dung sai theo Δt. | `checker/nft_reader.py`, `checker/rule_age.py`, `checker/independent_checker.py`, `scripts/analyze_rq1.py`, `tests/test_sc3_rule_age.py`, `tests/test_rq1_metrics.py`, `README.md`, `docs/shield.md` | `pytest -q`: 215 passed
- 2026-12-24 | Logger và RQ1 (đợt 2): `execution_status` success/failed/unknown do pipeline ghi (enforcement lỗi -> failed, không bịa `executed_id`). Checker tự phân loại NOOP / EFFECTIVE_NOOP / VERIFIABLE / UNVERIFIABLE / INVALID (không dùng `proposal_id != 0`). `checker/metrics.py` tính UPR, Invalid/Unverifiable Proposal Rate, Deny/Substitute/Intervention Rate, UER; mỗi tỷ lệ kèm tử số và mẫu số. Thi hành không xác minh được báo riêng. Chưa làm: mã ENF-xxx (chưa được nhóm duyệt; hiện chỉ có trạng thái); SC3 theo tuổi rule (thiếu `checker/nft_reader.py` và timestamp rule). | `checker/metrics.py`, `checker/independent_checker.py`, `logger/decision_logger.py`, `logger/log_schema.py`, `shield/pipeline.py`, `scripts/analyze_rq1.py`, `tests/test_rq1_metrics.py`, `tests/test_logger_pipeline.py` | `pytest -q`: 192 passed
- 2026-12-24 | SC4 theo ba trường hợp (R1): không có rule -> ALLOW (no-op hiệu lực); rule không do hệ thống quản lý -> DENY RC-401; registry lỗi, thiếu nhãn hoặc thiếu slot -> DENY RC-402. `RuleLabel` mặc định `registry_ok=False`, `from_dict` kiểm kiểu nghiêm (không nhận chuỗi "false"). `RuntimeActionShield.sc4_status` là nguồn duy nhất; checker SC4 nghiêm ngặt như vậy. Pipeline lấy nhãn từ `enforcement.snapshot_label()` khi không truyền. Chưa làm: SC3 theo tuổi rule (thiếu `checker/nft_reader.py` và timestamp rule). | `shield/shield.py`, `shield/models.py`, `shield/pipeline.py`, `shield/enforcement.py`, `checker/independent_checker.py`, `tests/test_sc4_managed.py`, `tests/test_shield_unit.py`, `tests/test_mutation.py`, `tests/test_run_cases.py` | `pytest -q`: 178 passed
- 2026-12-24 | Làm `docs/merge-guide.md` mục 3 (minanh): commit sửa `managed_rule_tag` thành tiền tố `saferl:` + `is_managed_comment` (a59d71f); gỡ `.pyc` và `logs/` khỏi git; merge `origin/dev`; chuyển `README.md`→`docs/shield.md`, `examples/`→`scenarios/dev/`, `examples/demo.py`→`scripts/demo.py`; sửa 3 đường dẫn trong test và script. Chưa làm: catalog 22 ID, R1–R3 (hạng mục 3). `docs/shield.md` còn lệnh cũ ghi `examples/` | `shield/enforcement.py`, `config/policy.yaml`, `tests/test_run_cases.py`, `scripts/run_cases.py`, `scripts/demo.py`, `docs/shield.md` | `pytest -q`: 121 passed; `run_cases.py scenarios/dev/sample_cases.yaml`: 11/11 khớp, log 0 lỗi

### thảo

- 2026-12-23 | Thêm `docs/merge-guide.md`: hướng dẫn minanh, minh, mạnh `merge origin/dev` vào nhánh mình, chuyển file theo `structure.md` (trả `README.md` về bản của `dev`; `shield.py` và `ppo_pilot_v4/` của mạnh để tạm ở `sim/legacy_pilot/`), rồi làm tiếp trên nhánh mình, merge vào `dev` sau (minanh trước); kèm danh sách đọc SPEC/review theo người. Chạy thử trên clone tạm (không đụng repo): làm đúng các bước cho cả ba nhánh rồi gộp vào `dev`, 0 conflict; `pytest -q` ở `minanh` sau khi chuyển: 112 passed | `docs/merge-guide.md`, `docs/structure.md`, `docs/progress.md` | chưa chạy `docker compose` hay lab (cần Docker host Linux); các sửa mount trong compose của `minh` ghi trong note là chưa kiểm
- 2026-12-23 | `docs/structure.md`: thêm bảng chuyển file cho nhánh `mạnh` (`shield.py` root và `ppo_pilot_v4/` không merge; `ShieldEnv` vào `sim/`; README thành `docs/sim.md`; báo cáo pilot vào `results/pilot_sim/`); không thêm thư mục mới | `docs/structure.md`, `docs/progress.md` | chưa chạy (chỉ sửa tài liệu)
- 2026-12-23 | `git fetch`; rà nhánh `mạnh` (`9088b38`) bằng `/code-review` và tự đọc lại code, báo cáo, metadata model, ghi kết quả thô vào `.claude/review-manh.md` theo khuôn `.claude/review-format.md`; cập nhật `docs/review.md` theo SPEC 3.2 và gộp `mạnh` vào đó (R5, R6, O17–O19, Y11–Y13, G13, quyết định #14, #15 ở mục 7; O13–O16, Y9, Y10, sửa R1, G3, G7, kế hoạch chuyển, mục quyết định); thêm hạng mục và quyết định #34 | `docs/review.md`, `docs/progress.md`, `docs/structure.md` | chưa chạy (chỉ đọc code qua `git show`; không chạy test hay code của nhánh `mạnh`)
- 2026-12-23 | Cập nhật `docs/structure.md` và `docs/progress.md` theo các quyết định mới; thêm `docs/SPEC.md` §16 (thay đổi so với bản 3.1, kèm lý do và hệ quả); thêm mục "Thay đổi ngoài checklist" và các hạng mục mới (sửa paper, mock aggressive và stress policy, fixture rule unmanaged, host prober, phần tùy chọn sau đo nền); cập nhật trạng thái #18, #20, #25, #28, #32 | `docs/SPEC.md`, `docs/progress.md`, `docs/structure.md` | chưa chạy (chỉ sửa tài liệu)
- 2026-12-23 | Cập nhật `docs/SPEC.md` theo quyết định của thảo: giữ P, V (§10, #24); SC4 kiểm bằng unit test và stress test, mở rộng 6 episode rule unmanaged là tùy chọn (§9.1, #26); `Discrete(22)` (#23); observation mặc định 18 chiều, chiều 19 `http_req_rate` tùy chọn sau đo nền (§5, #29); availability là metric (#33). Các dòng nhật ký phía dưới nói `Box(19)` và "bỏ P, V" là trạng thái lúc đó, đã được thay bằng dòng này | `docs/SPEC.md`, `docs/progress.md`, `docs/structure.md` | chưa chạy (chỉ sửa tài liệu)
- 2026-12-23 | Sửa `docs/SPEC.md` lên 3.2 theo nhận xét giảng viên: catalog `Discrete(22)` theo slot (§6, §7); `[OPEN]` bỏ hay giữ P, V trong reward (§10); gate và metric riêng cho port scan (§11, §12); SC4 định nghĩa cho `unblock` và trạng thái trước action (§7, §9.1); chuyển trạng thái rule, SC3 theo tuổi rule (§6, §9.1); health probe từ client (§4); `http_req_rate`, `Box(19)` (§5); phạm vi HTTP flood (§2); baseline benign-only nhóm 3, 5 và No-op/static lặp 3 lần (§11); hoãn held-out, ablation, brute-force, Slowloris. Thêm quyết định #23–#32; sửa #5, #15 | `docs/SPEC.md`, `docs/progress.md`, `docs/structure.md` | chưa chạy (chỉ sửa tài liệu; số episode và giờ là tính từ ước tính Δt=5s, chưa đo). Code `minanh` vẫn là 17 action, chưa sửa
- 2026-12-23 | Nâng `docs/SPEC.md` lên phiên bản 3.1 (giai đoạn sim/lab §4.0; hai loại seed và 3 model §10; port scan, gate cường độ, benign-only, quy mô lại §11; mitigation đo sau drop, tách DENY/SUBSTITUTE §12; checker chụp nft mỗi bước §9.1); cập nhật `docs/structure.md` (`experiment.yaml`, `nft_reader.py`, `models/`, `test.sha256`, `Dockerfile.client`); thêm hạng mục và quyết định #14–22 vào file này | `docs/SPEC.md`, `docs/structure.md`, `docs/progress.md` | chưa chạy (chỉ sửa tài liệu; mọi con số thời gian trong SPEC là ước tính, chưa đo)
- 2026-12-23 | Thêm `docs/review.md` (báo cáo rà soát); thêm vào `.gitignore`: `__pycache__/`, `*.pyc`, `logs/`, `test_private/`; ghi "Quy ước file sinh ra" | `docs/review.md`, `.gitignore`, `docs/progress.md` | `git check-ignore` khớp cả 4 mẫu; còn lại chưa chạy
- 2026-12-23 | Tạo skeleton thư mục (mỗi thư mục có `.gitkeep`), chuyển `SPEC.md` vào `docs/`, thêm `docs/structure.md` và `docs/progress.md` | `docs/`, các thư mục skeleton | chưa chạy (chỉ tạo file và thư mục)

### minh

-

### minanh

-

### mạnh

-
