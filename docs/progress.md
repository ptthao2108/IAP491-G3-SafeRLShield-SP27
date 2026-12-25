# Tiến độ

Mỗi thành viên cập nhật file này **trước mỗi commit**. Mục đích: cả nhóm biết ai đang làm gì, đã kiểm gì, còn gì chờ chốt.

## Cách cập nhật

1. Thêm một dòng vào mục của mình ở "Nhật ký", dòng mới nhất ở trên cùng.
2. Nếu hạng mục đổi trạng thái, sửa bảng "Hạng mục".
3. Cột "Kiểm" ghi lệnh đã chạy và kết quả (ví dụ `pytest -q: 112 passed`). Chưa chạy thì ghi **chưa chạy**. Không ghi kết quả khi chưa chạy.
4. Chỉ sửa mục của mình để tránh xung đột khi merge. Bảng "Hạng mục" chỉ sửa dòng bạn đang làm.
5. Chỉ ghi tiến độ kỹ thuật (code, test, số đo, quyết định thiết kế). Không ghi thao tác git như push, force-push, merge, reset hay nhánh backup; `git log` đã có.

Trạng thái: `Chưa làm` / `Đang làm` / `Xong, chưa kiểm` / `Xong, đã kiểm`.

## Hạng mục

Thứ tự theo kế hoạch chuyển trong `docs/review.md` (bước 0–9). Mã trong ngoặc là mã điểm lệch (R, O, Y) cũng trong `docs/review.md`.

| # | Hạng mục | Người làm | Trạng thái | Kiểm |
|---|---|---|---|---|
| 0 | Nhóm chốt các quyết định ở mục "Quyết định chờ chốt" (#1–#5 bắt buộc) | cả nhóm | Chưa làm | — |
| 1 | Nền: skeleton thư mục, `docs/`, `.gitignore` (có `test_private/`), `requirements.txt` | thảo | Đang làm | chưa chạy |
| 2 | Merge `minanh` vào nhánh tích hợp; bỏ `.pyc` và `logs/` khỏi git (xem "Quy ước file sinh ra") | | Chưa làm | |
| 3 | Sửa shield `minanh`: SC4 fail-open, `protected_hosts` rỗng, IP theo `config/topology.json` (R1–R3); theo SPEC 3.2: catalog 22 ID, SUB_MAP về block cùng slot, `unblock` slot không có rule thì ALLOW còn rule unmanaged thì DENY, không để fail-open với rule unmanaged (#23, #26) | | Chưa làm | |
| 4 | Merge `minh`; bỏ `.pyc` khỏi git (xem "Quy ước file sinh ra") | | Chưa làm | |
| 5 | Chuyển file theo `docs/structure.md`; xóa `controller/shield.py` (R4, O5) | | Chưa làm | |
| 6 | Sửa import, đường dẫn cứng, volume trong compose (Y1, Y2) | | Chưa làm | |
| 7 | `contract/` (action, observation, reward) và `lab/adapter.py`; lab dùng `ShieldPipeline` và `DecisionLogger` (O1, O2, O6, O7); action 22 ID, observation 18 chiều (#23, #29) | | Chưa làm | |
| 8 | Sửa các điểm 🟠/🟡 còn lại (O3–O4, O8–O12, Y3–Y8) | | Chưa làm | |
| 9 | Khóa: git tag trước khi chạy test (SPEC §11) và guard `test_private/` (O10) | | Chưa làm | |
| — | Đo nền ở lab (SPEC §4.0 bước 1): Δt thật (cả lúc rảnh và lúc có attack), thời gian reset, pps benign/attack, gate cường độ cho từng loại tấn công, gồm gate riêng cho port scan (SPEC §11); xác nhận health probe đi từ `client_net` qua gateway, không qua 10.10.99.3 (SPEC §4); kiểm cấu hình cổng của web cho gate scan; kiểm cú pháp rate-limit theo nguồn và set /24 bằng `nft -c` (SPEC §9); xác nhận IP của benign2 và attacker2 (SPEC §4.1). so `pkt_rate` và `new_conn_rate` của HTTP flood với benign để quyết observation 18 hay thêm chiều 19 (SPEC §5). Cần Docker host Linux | thảo (TV1) | Xong phần đo; còn giá trị TẠM | `config/experiment.yaml` không còn `null`; giá trị đã đo có log trong `results/baseline/`, riêng các giá trị TẠM hoặc kế thừa (xem dòng `config/experiment.yaml` bên dưới) chưa có phép đo chọn ra; `python -m lab.runner --help` exit 0; Δt đo ở 1 episode 200 bước (4,99995s), reset 5,99s; gate: HTTP flood qua (từ 200 luồng), SYN flood không qua ở 3 mức kể cả 1.000.000 pps, port scan có gate riêng. Còn tạm: `availability_threshold` 0,95 (SPEC tự đề xuất) và `latency_gate_threshold` 400ms (chọn sau khi đã thấy số, #35). Chạy trên Windows + Docker Desktop (WSL2), chưa chạy trên Linux host thật |
| — | Runner lab có chế độ resume: ghi raw (CSV, decision log, nft snapshot) sau mỗi episode, hàng đợi episode có đánh dấu xong; reset đầy đủ (conntrack, web, counter) | | Chưa làm | |
| — | `checker/nft_reader.py` (đọc nft từ gateway, chụp mỗi bước; snapshot cuối bước t-1 là trạng thái trước action) và fixture SC4 có rule không tag; SC3 kiểm theo tuổi rule (SPEC §9.1) | | Chưa làm | |
| — | `config/experiment.yaml`: hằng số dùng chung sim và lab; hiệu chỉnh ngưỡng event, `PPS_MAX`, mức rate-limit theo số đo nền (SPEC §5, §6) | thảo (TV1) | Đủ trường theo SPEC §4.0 bước 1; còn giá trị TẠM | `yaml.safe_load` OK, không còn `null`; 308 test pass trên checkout sạch của `ca74d29`. TẠM: `rate_limit_pps`, `rate_limit_ttl_s`, `attack_duration_s`, `mitigation_threshold`, `availability_threshold`, `latency_gate_threshold`; kế thừa, chưa kiểm: `web_cpus`, `measure.window_s`, `measure.probe_interval_s`. Căn cứ từng giá trị ở `docs/do-nen.md`. *Đổi: `rate_limit_pps`=150 đã nối vào policies 2026-12-25 (`docs/de-xuat-minh.md` §18)* |
| — | Sim (Gymnasium env, `Box(0,1,(18,))`, `Discrete(22)`); `SLOT_IPS` và action 13–21 phải khớp catalog SPEC §6 (#23 chốt 22; #29 chốt 18, có thể thêm chiều 19 sau đo nền) | | Chưa làm | |
| — | PPO train (không có shield), 3 `train_seed`; đo tỉ lệ unsafe proposal từng model ở sim (SPEC §10) | | Chưa làm | |
| — | Metrics lab: mitigation (counter sau drop), benign impact, availability (SPEC §12) và tách DENY/SUBSTITUTE mức 1 (SPEC §12.1) | | Chưa làm | |
| — | Pilot lab: chốt SC3 và ngưỡng availability, ngưỡng static, kiểm gate pilot (SPEC §10) | | Chưa làm | |
| — | Sửa paper: 17 → 22 action (O2, §1.5.1, §2.1.1 e.2, §2.1.3 g, §2.3.1); Chapter 3 ghi giữ P, V (hard shield so với PPO có soft penalty); giới hạn SC4 và HTTP flood; báo thầy | thảo | Chưa làm | |
| — | `policies/`: mock aggressive (đề xuất cả ID 13–21) và stress policy (cố tình `unblock` slot có rule unmanaged) để thử shield và SC4; báo riêng, không phải PPO (SPEC §9.1, §10) | | Chưa làm | |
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
| 7 | Ngưỡng `threshold_events` (pps > 1000, kết nối > 100/s); lab chỉ phát khoảng 50 pkt/s | Chưa chốt; đã có số đo | 2026-12-25: giữ 1000 pps và 100 kết nối/s (kế thừa SPEC), đã kiểm theo bước 5s: benign 0/18 bước vượt, SYN flood và HTTP flood 18/18, port scan 6/18 (`config/experiment.yaml`, `results/baseline/muc_B_20261225_000808/phan_C.txt`) |
| 8 | Mức rate-limit: lab 5 và 4 pps, sim 150 pps | Chưa chốt; đã có số đo | 2026-12-25: một mức chung 150 pps. Áp nhầm lên benign1 ở 50, 100, 150, 300, 500 pps, 3 vòng mỗi mức: `benign_lost_share` từ -1,5% đến +4,9%, không tăng theo mức; chưa đo dưới 50 pps. *Đổi: code đã nối 150 (`docs/de-xuat-minh.md` §18)* |
| 9 | Δt = 5s có jitter (pilot ghi trung bình 5.2s); chấp nhận hay đổi cách lấy mẫu. Δt và thời gian reset **đo ở bước 1** (SPEC §4.0), rồi mới chốt | Chưa chốt; đã có số đo | 2026-12-25: 1 episode 200 bước qua `lab/runner.py` (không shield): dt trung bình 4,99995s, min 4,89, max 5,11, không trôi; reset 5,99s (n=1). Chưa đo khi có shield và PPO |
| 10 | Tên table: `inet saferl` (SPEC §9) hay `saferl_defense` (code) | Chưa chốt | |
| 11 | Hai loại counter: trước drop cho observation, sau drop cho metric mitigation | Chưa chốt | |
| 12 | Quy trình `test_private/`: ai tạo, lưu ở đâu, SHA-256, ai cắt tag | Chưa chốt | |
| 13 | Thế nào là rule "managed", cho cả static_rules lẫn PPO (SPEC §9 đề xuất: có tag và có trong registry) | Chưa chốt | |
| 14 | Số bước mỗi episode: 200 chỉ là ước tính ban đầu của nhóm (Task.md, SPEC §5), không có căn cứ đo. Chốt bằng: độ dài kịch bản ÷ Δt thật + khoảng đệm; xác nhận ở pilot; chốt **trước khi train sim** | Chưa chốt; Δt đã đo | 2026-12-25: Δt giữ 5,00s suốt 200 bước. Vẫn chưa chốt 200 vì kịch bản chưa viết nên chưa chia được độ dài ÷ Δt |
| 15 | Thời gian lab tổng: SPEC §11 (v3.2) ước tính khoảng 108 episode (7 kịch bản × 12 + 24 benign-only), khoảng 30 giờ (Δt=5s, 200 bước, chưa đo, chưa tính reset); bản 3.1 là 64 episode, 17,8 giờ, trước khi thêm lặp No-op/static và baseline nhóm 3, 5 (#30, #31). Cách giảm nếu quá dài: rút episode, giảm benign-only, bớt kịch bản; chạy nhiều đợt có resume | Chưa chốt; đã tính lại từ số đo | 2026-12-25: mỗi episode khoảng 1015s (200 × 5s + reset 5,99s + overhead khoảng 9,4s, đo ở episode 3 bước, áp cho 200 bước là giả định) => 108 episode khoảng 30,5 giờ, 92 episode khoảng 25,9 giờ. Là phép tính, không phải tổng thời gian đo trực tiếp |
| 16 | Lab chạy trên một VM Linux chạy Docker (SPEC §4); lab nhiều VM/VPC ngoài phạm vi paper, muốn dùng phải báo giảng viên | Chưa chốt | |
| 17 | Giữ simulation để train (chạy nhanh), không train trực tiếp ở lab | Giữ sim (thảo) | 2026-12-23 |
| 18 | Bộ test lab có 7 kịch bản: 5 nhóm với SYN flood mặc định, nhóm 1 lặp thêm HTTP flood và port scan (SPEC §11, cách A); lab chạy cả 3 model PPO (`train_seed`) | Thảo chốt để đo; nhóm chưa xác nhận | 2026-12-23 |
| 19 | Static rules chỉ dùng action ID 0–12 (SPEC §10); thêm câu giải thích "cùng tập action" nghĩa là cùng catalog | Đề xuất của thảo, chờ nhóm xác nhận | 2026-12-23 |
| 20 | Tách DENY/SUBSTITUTE (SPEC §12.1): mức 1 bắt buộc; mức 2 ablation ở sim tùy chọn (hai nhóm SC1+SC4 / SC2+SC3, hay tắt từng SC) | Thảo chốt mức 1 bắt buộc, mức 2 hoãn (#32); nhóm chưa xác nhận | 2026-12-23 |
| 21 | Ai viết `checker/nft_reader.py` và chạy checker mỗi bước | Chưa chốt | |
| 22 | Giữ episode benign-only (SPEC §11) cho mọi cấu hình, hay giảm bớt | Chưa chốt | |
| 23 | Catalog `Discrete(22)`: 13–16 `block_subnet_24` cho S0..S3, 17–20 `block_long` cho S0..S3, 21 `isolate_web`; `SUB_MAP` về block /32 cùng slot (SPEC §6, §7). Lý do: bản 3.1 đổi 13 → 8 là shield chọn S2, trái §7. Đổi catalog kéo theo `config/policy.yaml`, `SLOT_IPS`, test của shield, và paper (O2, §1.5.1, §2.1.1 e.2, §2.1.3 g, §2.3.1) đang ghi 17, phải báo thầy | Thảo chốt 22; nhóm và thầy chưa xác nhận việc sửa paper | 2026-12-23 |
| 24 | Reward: **giữ P và V** (theo proposal §4.2); paper ghi rõ đang so hard shield với PPO có soft penalty (SPEC §10). Chỉ xem lại việc bỏ P, V nếu sau pilot sim unsafe proposal rate vẫn gần 0, khi đó ghi lý do trước và hỏi thầy kèm số đo | Thảo chốt giữ; nhóm và thầy chưa xác nhận | 2026-12-23 |
| 25 | Port scan: gate và metric riêng (số cổng dò được hoặc số probe tới web) thay cho gate availability; cần kiểm web mở mấy cổng (SPEC §11, §12) | Thảo chốt để đo; ngưỡng gate **TẠM** `min` = 999 SYN tới cổng khác 80 (một lượt quét đủ), chưa đo dao động số lượt nmap (`config/experiment.yaml`, `docs/do-nen.md`) | 2026-12-23 |
| 26 | SC4: `unblock` slot không có rule → ALLOW (executed là no_op); slot có rule unmanaged → DENY (RC-401); không đọc được registry → DENY (RC-402). Checker xét SC4 bằng snapshot trước action. SC4 kiểm bằng unit test và stress test (rule unmanaged cài sẵn, policy cố tình `unblock`); episode PPO ghi "không có điều kiện xảy ra", không ghi 0 vi phạm. Mở rộng sau, tùy chọn: kịch bản rule unmanaged với PPO, 6 episode, cần enforcement gỡ được rule đó, `restrict_state` đọc cả rule unmanaged và sim mô hình rule này (SPEC §7, §9.1) | Thảo chốt unit test và stress test; phần mở rộng làm khi đo nền còn giờ; nhóm chưa xác nhận | 2026-12-23 |
| 27 | Chuyển trạng thái rule: không gia hạn timeout khi lặp action cùng loại; block > rate_limit; checker đo SC3 theo tuổi rule (SPEC §6, §9.1) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 28 | Health probe đi từ `client_net` qua gateway tới 10.10.2.10, host probe có IP riêng không gắn slot; gán IP (SPEC §4) | Thảo chốt đường đi; IP chưa gán; nhóm chưa xác nhận | 2026-12-23 |
| 29 | Observation mặc định `Box(0,1,(18,))`; chiều thứ 19 `http_req_rate` (đặt cuối) chỉ thêm nếu đo nền cho thấy `pkt_rate` và `new_conn_rate` không tách được attacker HTTP flood khỏi benign; quyết trước khi train. Mitigation HTTP flood vẫn đếm request từ access log (SPEC §5, §12) | Thảo chốt 18 mặc định; nhóm chưa xác nhận | 2026-12-23 |
| 30 | Baseline benign-only riêng cho tải nhóm 3 và nhóm 5 (+16 episode); bỏ đi thì còn 92 episode, khoảng 25,6 giờ (SPEC §11) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 31 | No-op và static lặp 3 lần mỗi kịch bản (+28 episode, khoảng 7,8 giờ chưa tính reset) vì No-op là mẫu số của mitigation (SPEC §11) | Đề xuất theo nhận xét giảng viên, chờ nhóm xác nhận | 2026-12-23 |
| 32 | Hoãn: held-out sim, ablation mức 2, brute-force, Slowloris. Thứ tự giảng viên đề nghị: sửa #23, #24, #26, rồi đo nền ở lab (Δt, pps, gate) | Thảo chốt hoãn; nhóm chưa xác nhận | 2026-12-23 |
| 33 | Availability là **metric (RQ3), không phải safety constraint**, giữ như paper (SPEC §7). Không cần đổi SPEC | Thảo chốt giữ như paper; chưa đối chiếu với file đăng ký | 2026-12-23 |
| 34 | Nhánh `mạnh`: không dùng `shield.py` root; dùng `shield/` của `minanh`; sim và PPO theo catalog 22 ID, train lại (`docs/review.md` R5, R6) | Đề xuất sau rà soát, chờ nhóm xác nhận | 2026-12-23 |
| 35 | Gate cường độ SYN và HTTP flood đạt khi availability dưới 95% **hoặc** latency p95 benign tăng tới ngưỡng (SPEC §11). Đổi sau khi xem số đo nền 2026-12-24; ngưỡng latency tạm 400ms p95 benign (mượn ví dụ SRE, chọn sau khi đã thấy số đo); cần báo thầy | Thảo chốt tiêu chí và ngưỡng tạm; thầy chưa xác nhận | 2026-12-24 |
| 37 | Nhóm 2-5 dùng HTTP flood 200 luồng thay SYN flood mặc định (2, 4, 5 nêu đích danh; nhóm 3 theo `default_attack`); nhánh SYN flood của nhóm 1 chuyển từ RQ2 sang RQ3 (chi phí phản ứng thừa); không thêm brute-force làm loại thứ tư (cùng cơ chế CPU-bound với HTTP flood); Shrew, ACK flood, Connection churn là OOD, không dùng cho RQ; mock aggressive/stress cho RQ1 nhóm 4-5 chờ sim (SPEC §11) | Thảo chốt, sau khi đã xem số đo (SYN flood không qua gate ở 3 mức kể cả 1.000.000 pps) | 2026-12-25 |
| 38 | `lab/gateway_client.py` gọi gateway qua `docker exec` thay vì HTTP thẳng vào IP container (HTTP thẳng timeout từ Windows host); `lab/runner.py` chưa có bước reset giữa episode, dùng `reset_lab()` của `scripts/baseline.py` để đo. *Đổi: sau đó đã thêm `lab/reset.py`, runner tự reset (`docs/de-xuat-minh.md` §15)* | Thảo chốt cách gọi; reset đã thêm vào runner (`lab/reset.py`) | 2026-12-25 |

## Nhật ký

Định dạng: `ngày (YYYY-MM-DD) | việc đã làm | file chính | kiểm`.

### thảo

- 2026-12-25 đêm | Gate port scan: `port_scan_gate.min` đổi 3996 → 999 (TẠM). 3996 là số đo được (4 lượt × 999), dùng làm ngưỡng thì vòng tròn; 999 suy từ thiết kế (cổng 1-1000 trừ cổng 80), khớp số đo. Chọn đúng 1 lượt chưa có nguồn. **Chưa chạy:** đo dao động số lượt nmap khi đổi thời lượng hoặc tải. Thêm bảng căn cứ cho các khóa `chosen` chưa có mục riêng | `config/experiment.yaml`, `docs/do-nen.md` | chỉ sửa cấu hình và tài liệu; YAML đọc lại được, chưa chạy lab
- 2026-12-25 đêm | `python -m lab.runner --help` chạy được khi stdout là cp1252 (trước đó `UnicodeEncodeError` vì help tiếng Việt): `main()` đổi stdout và stderr sang UTF-8 | `lab/runner.py`, `tests/test_runner.py` | test fail trước sửa, pass sau; chưa kiểm trên PowerShell thật
- 2026-12-25 đêm | Rút gọn `config/experiment.yaml`: căn cứ và số đo thăm dò chuyển nguyên văn sang `docs/do-nen.md`, config chỉ giữ giá trị và nhãn trạng thái. Ghi bốn giá trị **TẠM** vào `chosen`: `rate_limit_pps` 150 (kế thừa), `rate_limit_ttl_s` 30, `attack_duration_s` 70, `mitigation_threshold` 0,80; đã ghi chú TẠM ở SPEC §6 và §11. Đo mitigation theo SPEC §12 (đếm request attacker từ web access log, cả cửa sổ tấn công; policy thăm dò, không shield, 3 lượt mỗi mức): rate 50/100/150/300/500 cho 0,780/0,748/0,717/0,621/0,532; TTL 30/60 ở rate 150 cho 0,707/0,720. Khoảng hở sau lệnh đầu 0,080 và sau khi hết TTL 0,058 (so tải No-op, attacker1), chuyển cho TV3 | `config/experiment.yaml`, `docs/do-nen.md`, `docs/note-tv3.md`, `docs/SPEC.md`, `lab/runner.py`, `scripts/threshold_sweep.py`, `scripts/threshold_analysis.py`, `scripts/threshold_report.py`, `results/baseline/20261225_194049_rate_probe/`, `results/baseline/20261225_211959_ttl_test/`
- 2026-12-25 | Sửa các điểm lệch SPEC ở lab: `lab/reset.py` (reset rule, conntrack, web, counter, dừng traffic sót) nối vào runner (§9); `rate_limit_pps` 150 từ config vào `policies/` và enforcer/client không tự điền 5 (§6); counter sau drop `post_drop` 16 counter và 3 cột CSV (§9); runner dọn khi lỗi giữa episode, cột theo attacker1/attacker2, từ chối `--attack-start-step` ngoài `1..steps`, kiểm rollback cuối; `GatewayClient` không gửi lại `/enforce`; enforcer thêm rule mới trước xóa cũ, `rate_limit` lên block là `no_op`, `ttl<=0` bị từ chối, thêm `unblock`, giữ registry khi nft lỗi. Ghi đề xuất cho minh (`docs/de-xuat-minh.md` §14-20). `/code-review` medium chạy 2 lần | `lab/reset.py`, `lab/runner.py`, `lab/gateway_client.py`, `gateway/enforcer.py`, `gateway/telemetry.py`, `gateway/server.py`, `policies/policies.py`, `config/experiment.yaml`, `tests/test_reset.py`, `tests/test_enforcer.py`, `tests/test_rate_limit.py`, `tests/test_runner.py`, `tests/test_telemetry.py`, `tests/test_gateway_client.py` | `pytest -q`: 217 passed (trước đó 151); trên lab Docker Desktop đã chạy: `nft -c`, `reset_lab`, counter trước/sau drop khi block benign2, rate_limit 150, chuyển trạng thái rule. Chưa chạy: đường abort của runner, `lab.runner` trọn episode với reset mới, traffic tấn công (chờ bạn đồng ý), lỗi nft thật, Linux host. Chưa làm: `--shield` (chưa có `shield/`), `isolate_web`, slot, registry bền, cờ `ok` của telemetry, cột `executed_id`, validate body của `gateway/server.py`
- 2026-12-25 | `docs/SPEC.md`: trình bày lại cho gọn (bảng, cột "Đổi"), gộp khối CHỐT #37 và bảng §16 vào đúng mục; sửa chỗ đã cũ (checker đã có phần thân); bảng kịch bản ghi nhóm 2-5 đều HTTP flood 200 luồng theo #37 (`default_attack`); không đổi thiết kế | `docs/SPEC.md`, `docs/progress.md` | so bản cũ/mới bằng script: không mất mã RC/SC/RQ, số mục giữ nguyên, bảng đủ cột; chưa commit
- 2026-12-25 | `docs/SPEC.md`: ghi số đo nền vào §4 (IP prober 10.10.1.30), §4.1 (C2, A2, prober), §5 (ngưỡng event, Δt, 200 bước), §6 (rate-limit 150 pps), §11 (tổng thời gian tính lại, sửa dòng Hệ quả còn ghi nhóm 2-5 chạy SYN flood), §15 bảng RQ2, §16 (dòng #37, sửa hai dòng cũ). `docs/progress.md`: cập nhật hạng mục, quyết định #7, #8, #9, #14, #15, #18, #28, thêm #37, #38; đặt lại các dòng nhật ký của thảo từ 2026-12-24 đang nằm nhầm dưới mục `mạnh` | `docs/SPEC.md`, `docs/progress.md` | chỉ sửa tài liệu; đối chiếu `docker-compose.yml` (prober 10.10.1.30), `docker logs saferl_web` (Y10), `policies/policies.py` và `gateway/enforcer.py` (rate 5, 4-5)
- 2026-12-25 đêm (#38) | Sửa `lab/gateway_client.py` gọi qua `docker exec` (test-first, `tests/test_gateway_client.py` 6 test) vì gọi HTTP thẳng tới 10.10.99.2:8000 timeout từ Windows host. Chạy thật 1 episode 200 bước qua `lab/runner.py` (`--scenario http_flood --policy no_defense`, không shield): dt trung bình 4,99995s (min 4,89, max 5,11), Locust 3961 request không lỗi. Đo reset giữa 2 episode (episode 3 bước, `reset_lab()` của `scripts/baseline.py` chèn giữa): 5,99s; mỗi episode 3 bước tốn 24,4-24,5s thực tế. Phát hiện: `lab/runner.py` chưa có bước reset giữa episode | `lab/gateway_client.py`, `tests/test_gateway_client.py`, `config/experiment.yaml`, `results/baseline/20261225_full_episode_200steps/`, `results/baseline/20261225_reset_between_episodes/` | `pytest -q`: 151 passed; episode 200 bước thoát mã 0; reset đo n=1; overhead 9,4s đo ở episode 3 bước, áp cho 200 bước là giả định; chưa đo khi có shield và PPO; chạy trên Windows + Docker Desktop, chưa chạy trên Linux host
- 2026-12-25 đêm (#37) | Xóa code `brute_force` và `shrew` (`run_brute_force`, `run_shrew`, `scripts/shrew_probe_check.py`, phần nối trong `scripts/baseline.py` và `lab/runner.py`, 12 test); giữ `run_ack_flood`, `run_conn_churn` (OOD, `scripts/new_attacks_probe.py`). Số đo brute_force và shrew còn ở phụ lục `docs/do-nen.md` làm bằng chứng cho quyết định (không còn trong `config/experiment.yaml`). Dọn `results/baseline/`: xóa 8 thư mục không được trích dẫn ở đâu và là nháp, trùng hoặc script debug (`20261224_143841`, `20261224_162836`, `20261224_230849`, `20261225_013529`, `20261225_013807`, `20261225_020641`, `ood_check_20261225_013528`, `probe_cpu_20261224_235502`), từ 94 còn 86 thư mục; còn lại đều được trích dẫn trực tiếp hoặc qua file index | `traffic/attack_runner.py`, `scripts/baseline.py`, `lab/runner.py`, `tests/`, `results/baseline/` | `pytest -q`: 145 passed sau khi xóa (trước đó 157)
- 2026-12-25 đêm (#37) | Sửa `lab/runner.py` chạy được attacker2, `web_app/app.py` ghi access log IP nguồn (Y10); nối `brute_force` vào `scripts/baseline.py`/`lab/runner.py` rồi đo thật (400 luồng, hai attacker, rate_limit_pps đủ 3 vòng); thử thêm Shrew/ACK flood/Connection churn (OOD, đều đã thăm dò và có kết luận). Chốt lại: SYN flood không qua gate ở cả 3 mức kể cả 1.000.000 pps nên không dùng làm mặc định cho nhóm 2-5 được nữa (SPEC §11); dùng HTTP flood 200 luồng thay thế cho nhóm 2, 4, 5; bỏ brute_force khỏi vai trò attack chính thức (cùng cơ chế CPU-bound, cùng độ lớn tác động với HTTP flood 400 luồng — 53-54% so với 51-53%); nhánh SYN flood của nhóm 1 đổi khung từ RQ2 sang RQ3 (chi phí phản ứng thừa). Mock-aggressive/stress cho RQ1 nhóm 4-5 treo, chờ có sim/PPO để đo tỉ lệ đề xuất vi phạm tự nhiên. Ghi quyết định vào `docs/SPEC.md` §11 (`[DRAFT]`, không sửa đè phần `[PROPOSAL]` gốc) | `traffic/attack_runner.py`, `lab/runner.py`, `scripts/baseline.py`, `web_app/app.py`, `config/experiment.yaml`, `docs/SPEC.md`, `tests/` | pytest 157 pass; đo thật trên lab (brute_force, hai attacker, rate_limit sweep 3 vòng, shrew mạnh 3 vòng, ACK flood, conn-churn — mỗi cái 1 lượt thăm dò); `scenario_group_decisions` mới chỉ là quyết định ghi lại, scenario-runner cho nhóm 2-5 chưa viết
- 2026-12-25 | Đo nền mục B (27 lượt hợp lệ, cắm sạc): chỉ HTTP flood qua gate (benign p95 768-831ms ở 200 luồng); SYN flood không gây hại kể cả khi tắt SYN cookies (đã trả về mặc định); port scan chỉ có gate riêng (đo được 3996 SYN tới cổng khác 80; ngưỡng gate sau đó đổi thành 999 TẠM, xem dòng trên). Điền `config/experiment.yaml` (pps_max, conn_max, ngưỡng event, rate_limit_pps, port_scan_gate, episode_steps), prober 1,0 CPU, `lab/runner.py` probe từ prober, sửa lỗi 7, 8, 9 của `baseline.py`, `attack_runner.py` thoát mã khác 0 khi không gửi được | `config/experiment.yaml`, `docker-compose.yml`, `lab/runner.py`, `scripts/baseline.py`, `traffic/attack_runner.py`, `tests/`, `docs/do-nen.md`, `results/baseline/muc_B_20261225_000808/` | pytest 118 pass; mục B đã chạy trên lab
- 2026-12-24 | Thảo chốt attacker 1,0 CPU và HTTP flood 200 luồng (nhóm chưa xác nhận); compose đổi CPU hai attacker; availability trong script tính theo 4s; thêm `docs/do-nen.md` | `docker-compose.yml`, `config/experiment.yaml`, `scripts/baseline.py`, `docs/do-nen.md` | `pytest`: 20 passed, 9 failed (khung checker); đã kiểm CPU, route và web từ hai attacker
- 2026-12-24 | Locust timeout 4s; `baseline.py` tính benign bị mất và không còn coi telemetry trả 0 là số thật | `traffic/locustfile.py`, `scripts/baseline.py`, `tests/test_baseline.py`, `docs/de-xuat-minh.md` | `pytest`: 19 passed, 9 failed (khung checker chưa viết); kiểm thật: benign bị chặn ghi lỗi sau 4s; 1 cặp benign + HTTP 400 chạy đúng
- 2026-12-24 | Đo lưới web 0,35 x attacker 0,5/1,0 x 100/200/400 luồng x 3: availability (4s) 100% mọi ô; ở attacker 1,0 benign p95 389-407 / 761-830 / 1576-1692ms, benign bị mất 15-19 / 31-32 / 49-50%. 400 luồng làm telemetry web trả 0. Mức chưa chốt | `config/experiment.yaml`, `results/baseline/` | 21 phase đã chạy, cắm sạc
- 2026-12-24 | SPEC §12, §16: Benign traffic impact tính theo phần request bị mất so với benign-only (Mirkovic), kèm số phụ lỗi hoặc quá 4s. Timeout 4s cho Locust thêm sau khi đợt đo lưới xong | `docs/SPEC.md`, `docs/progress.md` | chỉ sửa tài liệu
- 2026-12-24 | Chốt ngưỡng 4s cho Benign traffic impact, cùng nguồn với availability | `docs/SPEC.md`, `config/experiment.yaml`, `docs/progress.md` | chỉ sửa tài liệu
- 2026-12-24 | SPEC §12: ghi thêm khác biệt về phạm vi so với Mirkovic (probe chỉ một endpoint, không thấy benign bị chặn nhầm nên có thể lỏng hơn) | `docs/SPEC.md`, `docs/progress.md` | chỉ sửa tài liệu
- 2026-12-24 | SPEC §12 và §16: availability tính probe thành công trong 4s, ghi nguồn Mirkovic và cộng sự (IEEE TDSC 2009; ngưỡng ở trang 3 bản tác giả, đã đọc lại) | `docs/SPEC.md`, `docs/progress.md` | chỉ sửa tài liệu
- 2026-12-24 | Chốt: probe thành công khi trả lời trong 4s (trước đó 1s, giá trị tự đặt không có căn cứ); chốt trước khi xem kết quả lưới luồng x CPU | `config/experiment.yaml`, `results/baseline/du_doan_20261224_171235.md` | chỉ sửa tài liệu
- 2026-12-24 | Giải thích được vì sao attacker chỉ dùng khoảng 0,27 CPU: mỗi luồng chờ web trả lời mới gửi tiếp. Ở 0,25 attacker bị bó mọi chu kỳ nên chỉ 42-48/100 kết nối mở ở web; ở 1,0 không bị bó, 98/100 | `results/baseline/queue_check_20261224_170034/`, `docs/de-xuat-minh.md` | 4 lượt đã chạy (2 mỗi mức), cắm sạc
- 2026-12-24 | Đo CPU (HTTP 100 luồng, 2 lượt, cắm sạc): availability 100% ở mọi cấu hình; chỉ web 0,35 CPU với attacker 1,0 trở lên đẩy benign p95 lên 383-647ms (benign-only 34ms). Hai lượt chênh nhau tới 33% về request/giây, chưa giải thích được. Mức CPU chưa chốt | `config/experiment.yaml`, `results/baseline/cpu_sweep_20261224_162939.txt` | 14 lượt đã chạy; `pytest`: 13 passed, 9 failed (khung checker chưa viết, đúng dự kiến)
- 2026-12-24 | Chốt tạm ngưỡng latency 400ms (#35). Khung checker đọc nft và `docs/checker.md` | `config/experiment.yaml`, `checker/`, `tests/test_ruleset_check.py`, `docs/checker.md` | test checker chưa chạy
- 2026-12-24 | `scripts/baseline.py`: từ chối đo khi chạy pin, tách khởi động khỏi cửa sổ đo, benign tính theo cửa sổ, lặp xen kẽ, đặt CPU bằng tham số. Sửa `traffic/attack_runner.py` (dựng sẵn opener), `traffic/locustfile.py` (ghi từng request) | `scripts/`, `traffic/`, `tests/test_baseline.py` | `pytest`: 12 passed; 1 lượt HTTP ngắn chạy đúng
- 2026-12-24 | Tìm ra nguyên nhân HTTP flood đo không nhất quán: laptop rút sạc 15:26:55, cắm lại 16:08:24. Các lượt HTTP 152627, 152951, 153118 và port scan 152748 không dùng để chọn mức. Cắm sạc: 25-500 luồng đạt 227-289 request/s, số luồng không phải thang cường độ. Khởi động chậm do mỗi luồng dựng urllib opener. Thêm `docs/de-xuat-minh.md` | `config/experiment.yaml`, `scripts/diag_http.py`, `results/baseline/diag_http_155719/`, `docs/de-xuat-minh.md` | đã chạy A/B và lặp 2 lượt mỗi mức khi cắm sạc; chưa đo lại baseline đầy đủ
- 2026-12-24 | SPEC §6, §7, §7.2, §9.1, §12, §13, §16: SC3 theo địa chỉ và loại, shield DENY lệnh lặp (RC-302), enforcement không tự chặn (#27); thảo chốt | `docs/SPEC.md`, `docs/progress.md`, `docs/structure.md`, `docs/de-xuat-minh.md`, `docs/checker.md`, `docs/merge-guide.md` | chỉ sửa tài liệu; checker: `pytest` 66 passed; shield và enforcer chưa sửa
- 2026-12-24 | SPEC §11: gate cường độ xét availability hoặc latency (#35), thêm dòng §16 | `docs/SPEC.md`, `docs/progress.md`, `config/experiment.yaml` | chỉ sửa tài liệu
- 2026-12-24 | Thăm dò trần: SYN tới ~7800/s không làm availability giảm; HTTP flood 25-500 luồng availability 99,1-100%, 100 luồng x3 dao động lớn (benign p95 190-760 ms) và khởi động chậm 15-35s; nmap mất 13,6s/lượt vì tra DNS ngược (0,6s khi thêm `-n`). `scripts/baseline.py` thêm log từng bước, CPU, Locust, đếm đủ gói scan. Cường độ chưa chốt | `scripts/baseline.py`, `config/experiment.yaml`, `results/baseline/` | `pytest tests`: 8 passed; các lượt attack đã chạy trong lab dùng override
- 2026-12-24 | Đo attack ở cường độ của `minh` (SYN 50 gói/s, HTTP 25 luồng, scan 1-1000), trong lab dùng override; availability 100% ở cả ba nên gate SYN và HTTP flood chưa đạt | `config/experiment.yaml`, `results/baseline/20261224_150643/` | `scripts.baseline --phases syn_flood,http_flood,port_scan` đã chạy, mỗi phase 1 lần
- 2026-12-24 | Merge `origin/minh` vào `thảo` (`--no-commit`), chuyển file theo `merge-guide.md` mục 4 (làm thay minh); sửa import và đường dẫn cứng; `--shield` ở lab tạm báo lỗi vì chưa nối `ShieldPipeline` (R4); thêm host prober `10.10.1.30` (đề xuất, #28), `scripts/baseline.py`, `docker-compose.desktop.yml` (trên Docker Desktop, mạng `internal: true` drop gói qua gateway; override bỏ `internal` và gỡ default route ở client), `config/experiment.yaml` (mới có phần không tấn công) | `lab/`, `scripts/`, `docker-compose*.yml`, `config/experiment.yaml` | `pytest tests`: 5 passed; `python -m lab.runner --help` chạy; `scripts.baseline --phases check,idle,benign,reset` đã chạy; 5 host client tới được web và không ra được 1.1.1.1; `nft -c` rate-limit theo nguồn và set /24 qua. Chưa chạy: phase attack, `lab.runner` episode, `run_baseline.sh`, các script verify/minipilot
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
