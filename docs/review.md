# Báo cáo rà soát repo SafeRL-Shield và đề xuất tổ chức lại

Báo cáo đối chiếu code của bốn nhánh `minanh`, `minh`, `mạnh`, `thảo` với `docs/SPEC.md` bản 3.2 (lần rà đầu theo bản 3.1, cập nhật lần hai và lần ba). `minanh` và `minh` rà ở R1–R4, O1–O16, Y1–Y10, O20–O22, Y14–Y17 (và O28, Y20, Y21); `mạnh` (sim, shield riêng, PPO pilot, model1) ở R5, R6, O17–O19, O23–O27, Y11–Y13, Y18, Y19, Y22, G13; lần rà 2026-12-28 của `minanh` thêm O28, Y20, Y21. `thảo` là nhánh ráp: không có phát hiện riêng, mục 1.1 ghi trạng thái từng điểm trên `thảo`. Đây là rà soát code, không đánh giá cá nhân. Mục 7 là các câu hỏi cần cả nhóm chốt trước khi merge. Tiến độ xử lý ghi ở `docs/progress.md`.

**Mốc rà soát (2026-12-23):** `main` `c7e2777`, `minanh` `ad0a44c`, `minh` `9e7a381`, `mạnh` `9088b38`. Cập nhật lần hai: `git fetch` không thêm commit nào cho `minanh` và `minh`, nên các kết quả "chạy thử" cũ còn giá trị; thêm O13–O16, Y9, Y10 và sửa các điểm lệch SPEC 3.2. Rà `mạnh` bằng `/code-review` rồi tự đọc lại `shield.py`, `README.md`, `REPORT.md`, `comparison.md`, `variants_pilot_set.csv` và metadata model bằng `git show`; không chạy code của nhánh (không chạy được, O17). Nhánh nào có commit mới thì các điểm dưới đây cần kiểm lại.

**Mốc cập nhật lần ba (2026-12-27):** `thảo` đã merge `origin/mạnh` đến `81459db` (`775906e`: `contract/observation.py`, `sim/env.py` bản scaffold, `sim/legacy_pilot/`, `tests/test_observation.py`, `docs/sim.md`, `results/pilot_sim/`); phần sau đó của `mạnh` (`442357f` và ba commit upload: sim hiệu chỉnh, `contract/actions.py`, `scripts/`, `models/model1/`) chưa vào `thảo`. Các mốc: `minanh` `8b0d212` (đã nằm trong lịch sử `thảo` qua merge `c60a666`; `shield/`, `checker/`, `logger/` không đổi so với `ad204c7` đã rà ngày 2026-12-25, chỉ thêm `policies/`, fixture và test), `minh` `9e7a381` (không đổi), `mạnh` `7f06b39` (rà bằng `/code-review` mức high, đọc bằng `git show`, không chạy code; số liệu của `mạnh` là số của nhánh, chưa tái lập), `thảo` `a9c6c62` cộng thay đổi chưa commit trong working tree (đối chiếu bằng cách đọc code và test; những chỗ ghi "chạy thử" lấy từ `docs/progress.md`). Kết quả thô nằm ở `.claude/review-minanh.md`, `.claude/review-manh.md` (và `.claude/review-manh-81459db.md` cho bản rà trước).

**Mốc cập nhật lần bốn (2026-12-28):** `git fetch` rồi rà lại hai nhánh. `minanh` `e7c54b9` (6 commit sau `8b0d212`, hai trong số đó là merge `origin/thảo`; phần khác `thảo` `9eb4c06` là 32 file: `checker/label_from_nft.py`, `checker/metrics.py`, `checker/nft_reader.py`, `scripts/analyze_rq1.py`, fixture và test): chạy thử trên bản `git archive` ngoài working tree, `pytest -q` **987 passed** (venv riêng, có `gymnasium` 1.4.0), `grep "import shield" checker/` rỗng, không conflict văn bản với `thảo` (`git merge-tree`). `mạnh` vẫn `7f06b39` (không có commit mới): chạy thử `pytest -q tests` 7 passed và các probe cho O23, Y18, O26, hash của model1 (kết quả mới: O27, Y22). `minh` vẫn `9e7a381`. Kết quả thô ở `.claude/review-minanh.md` (bản cũ `ad204c7` ở `.claude/review-minanh-ad204c7.md`) và `.claude/review-manh.md` (bản 2026-12-27 ở `.claude/review-manh-7f06b39-2026-12-27.md`). Mã mới: O27, O28, Y20, Y21, Y22.

*Đổi:* báo cáo là ảnh chụp tại mốc rà soát; tiến độ xử lý code ở `docs/progress.md`. Chỗ SPEC đổi sau đó được chú thích *Đổi:* ngay tại mục. Mã R/O/Y/G giữ nguyên qua các lần cập nhật (nhiều file tham chiếu); mã mới đánh tiếp số.

**Ghi chú trạng thái:**
- **(chạy thử)**: đã chạy trên bản sao tạm của nhánh, repo không bị đụng.
- **(chỉ đọc)**: chỉ đọc code, chưa chạy.
- **(giả định)**: chưa thấy code.

`main` ở `c7e2777`, chưa có code. `dev` (`605c07e`) đã nhận `thảo` qua PR #2. Không nhánh nào có `test_private/`, và báo cáo này không đọc thư mục đó. *Đổi (2026-12-27): ở lần rà đầu `thảo` trùng `c7e2777` và chưa có code; nay `thảo` có lab, gateway, policies, checker, contract (xem mục 1.1).*

---

## 1. Tóm tắt

| Mức | Số điểm |
|---|---|
| 🔴 Nghiêm trọng | 6 |
| 🟠 Cao | 29 |
| 🟡 Trung bình | 23 |
| 🟢 Đúng spec | 11 |

**4 việc cần sửa trước:**
1. Sửa 3 lỗi fail-open trong shield của `minanh` (R1–R3): SC4 thiếu label, `protected_hosts` rỗng, IP sai.
2. Thay shield của lab (`minh`) và shield riêng của `mạnh` bằng shield đúng SPEC của `minanh` (R4, R5): lab qua một adapter, sim qua `ShieldPipeline`.
3. Chốt một nguồn duy nhất cho action ID, slot order và IP (`config/` + `contract/`) trước khi viết sim, PPO hay adapter (O1, O2).
4. Đổi catalog sang 22 ID theo SPEC 3.2 (O13): kéo theo `policy.yaml`, `SUB_MAP` và test của `minanh`; model PPO 17 action ở `mạnh` phải train lại (R6). Xin tác giả `mạnh` đẩy phần còn thiếu (mã sim, scripts, logs, model `.zip`, O17) trước khi tin số nào trong `REPORT.md`.


*Đổi (2026-12-27):* việc 1 xong trên `thảo` (R1–R3, kèm O20, O22, Y14, Y15 từ lần rà `minanh` ngày 2026-12-25). Việc 2 xong: shield lab đã xóa, `lab/runner.py --shield` chạy qua `ShieldPipeline` (R4); shield riêng của `mạnh` (R5) chưa ráp. Việc 3 làm một phần: `config/topology.json`, `contract/observation.py` và `contract/telemetry_adapter.py` có; `contract/actions.py` chỉ có ở `mạnh` (O1, O26). Việc 4: sim của `mạnh` nay đã dùng catalog 22 ID, nhưng model1 train theo sim chưa gia hạn rule (O23) và suy biến thành `unblock` thừa (O24) nên chưa dùng làm baseline PPO; vẫn phải train lại sau khi sửa sim.

## 1.1 Trạng thái trên `thảo` (2026-12-27; hàng O27, O28, Y20–Y22 và chú thích `minanh:` thêm 2026-12-28; sau khi ghép `mạnh` `7f06b39` vào `thảo` 2026-12-28 các hàng R6, O17, O19, O23, O24, O27, Y18, Y22 đổi trạng thái)

Nhãn: **Đã sửa** (thấy code hoặc test trên `thảo`), **Một phần**, **Còn mở**, **Chưa kiểm** (chưa đọc lại ở mốc này), **Thuộc `mạnh`** (nằm ở bản mới của `origin/mạnh`, `7f06b39`, chưa vào `thảo`; `thảo` mới merge `origin/mạnh` đến `81459db`, commit `775906e`). Bằng chứng là đọc code và test trên `thảo`; trừ khi ghi "đã chạy", không có điểm nào được chạy lại trên nft hoặc lab thật cho mục này. Đường dẫn dạng `mạnh:...` là file chỉ có trên `origin/mạnh`, dạng `minanh:...` chỉ có trên `origin/minanh` (`e7c54b9`, chưa vào `thảo`).

| Mã | Nhánh | Trạng thái | Bằng chứng |
|---|---|---|---|
| R1 | `minanh` | Đã sửa | `shield/models.py` (`registry_ok` mặc định False, `from_dict` kiểm kiểu), `tests/test_sc4_managed.py`; chạy trên `MockEnforcement` và fixture |
| R2 | `minanh` | Đã sửa | `shield/config.py:100` (`protected_hosts` rỗng raise `PolicyError`), `tests/test_sc1_protected.py` |
| R3 | `minanh` | Đã sửa | `config/topology.json` là nguồn IP; `shield/config.py:62` từ chối policy còn `addresses` |
| R4 | `minh` | Đã sửa | controller/shield.py đã xóa; `lab/runner.py` dùng `ShieldPipeline` qua `lab/enforcement_adapter.py`; progress ghi đã chạy `--shield` trên lab thật (pilot) |
| R5 | `mạnh` | Còn mở | `sim/legacy_pilot/shield_manh.py` đã vào `thảo` qua merge `775906e` (đã dời khỏi root, vẫn không theo §7, không dùng); chưa có wrapper sim gọi `ShieldPipeline`; hướng xử lý là dùng `shield/` của `minanh` (progress #34, đề xuất) |
| R6 | `mạnh` | Còn mở | sim mới của `mạnh` dùng catalog 22 (`contract/actions.py`); model 17 action còn ở `sim/legacy_pilot/`; model1 train theo sim lệch SPEC (O23) |
| O1 | `minh` | Một phần | `lab/proposal_map.py` (đổi hai chiều lệnh và ID, lệnh lạ thì DENY RC-901); chưa có contract/actions.py trên `thảo` (có ở `mạnh:contract/actions.py`, xem O26) |
| O2 | `minh` | Đã sửa | `contract/observation.py` (18 chiều), `contract/telemetry_adapter.py`, `tests/test_telemetry_adapter.py` |
| O3 | `minh` | Đã sửa | `gateway/telemetry.py:337-343` (chỉ cập nhật tốc độ khi đọc counter thành công; dt tính từ lần đọc thành công); chỉ đọc |
| O4 | `minh` | Một phần | `gateway/enforcer.py:283` (flush lỗi thì giữ registry), `/state` trả `active_rules`; chưa có `GET /registry`, registry không bền |
| O5 | `minh` | Đã sửa | controller/shield.py đã xóa; còn `sys.path.insert` ở `scripts/analyze_rq1.py:15`, `scripts/demo.py:9`, `scripts/run_cases.py:20`, `scripts/lab_up.py:14` (nhỏ) |
| O6 | `minanh` | Một phần | `logger/log_schema.py:25` (8 trường tái lập), `lab/runner.py:334` truyền chúng; `model_id` và `train_seed` hiện là None vì chưa có model |
| O7 | `minh` | Một phần | `gateway/telemetry.py` có counter sau drop (`post_*`) cho metric; `contract/reward.py` chỉ là comment; `lab/runner.py:184` `compute_reward` vẫn không theo §10 và chỉ ghi CSV |
| O8 | `minh` | Một phần | `lab/runner.py:664` (`--scenario-seed`), `--attackers`; scenario-runner nhóm 2-5 chưa viết |
| O9 | `minh` | Đã sửa | `lab/reset.py` (diệt traffic sót, rollback, `conntrack -F`, restart web, xóa counter; bước nào lỗi thì raise) |
| O10 | `minh` | Một phần | `.gitignore` có mục test_private/, `.github/CODEOWNERS`; chưa có script SHA-256 và git tag |
| O11 | `minanh` | Một phần | `checker/metrics.py:43` đếm `unknown_execution` (báo trong kết quả); `scripts/analyze_rq1.py` chưa thoát khác 0 khi có dòng thiếu `executed_id` |
| O12 | `minh` | Một phần | `gateway/server.py` vẫn bind `0.0.0.0` và không xác thực, nhưng từ 2026-12-27 chỉ nhận nguồn trong `GATEWAY_API_ALLOW` (mặc định loopback, controller 10.10.99.10 và 10.10.99.254, nguồn khác kể cả web server nhận 403; chưa xác thực); `lab/gateway_client.py` không còn ném `HTTPError`, trả JSON và caller kiểm `ok` |
| O13 | `minanh` | Đã sửa | `config/policy.yaml:41` (ID 21 `isolate_web`), `substitute_map` về block /32 cùng slot |
| O14 | `minanh` | Đã sửa | `checker/episode_check.py`, `lab/nft_snapshot.py`, `checker/nft_reader.py`; chưa chấm episode nào của thí nghiệm chính |
| O15 | `minh` | Một phần | `gateway/enforcer.py`, `tests/test_enforcer.py` (31 test); `isolate_web` đã có (2026-12-27); còn thiếu slot (`/24` và `/32` tách khóa), registry bền |
| O16 | `minh` | Đã sửa | `lab/runner.py` probe từ `saferl_prober` (10.10.1.30) qua gateway; `gateway/telemetry.py` vẫn có probe riêng trong gateway |
| O17 | `mạnh` | Một phần | `sim/env.py`, `scripts/train_ppo.py`, `models/model1/` đã vào `thảo` (2026-12-28); thiếu requirements-train.txt; số chưa tái lập (Y19) |
| O18 | `mạnh` | Thuộc `mạnh` | chưa đọc lại held-out cũ ở `7f06b39`; model1 đánh giá trên seed 20000-20049 (`mạnh:models/model1/eval_seed20000.json`) |
| O19 | `mạnh` | Còn mở | `info` của sim có `proposal_id`, `final_id`, `executed_id` nhưng không dùng `DecisionLogger`; chưa đọc lại log |
| Y1 | `minh` | Một phần | shield và checker đọc `config/topology.json`; `gateway/telemetry.py:23-26` còn IP cứng |
| Y2 | `minh` | Một phần | đường dẫn cứng của `BASE_DIR` đã hết (không còn `b1b0y` trong `*.py`); tên table `saferl_defense` giữ (`gateway/enforcer.py:30`), chờ quyết định #10 |
| Y3 | cả hai | Đã sửa | `.gitignore` (cho `__pycache__`, `.pyc` và logs gốc); `git ls-files` không còn `.pyc` |
| Y4 | `minanh` | Một phần | `shield/pipeline.py` bắt lỗi `apply` (ghi `failed`) và `snapshot_label`; `logger.log` ném sau khi rule đã áp thì vẫn mất dòng log |
| Y5 | `minh` | Đã sửa | `config/topology.json` chỉ có WEB là protected, theo SPEC §4.1; quyết định #2 vẫn chưa chốt |
| Y6 | `minh` | Một phần | `gateway/telemetry.py:330` lấy mốc ngay sau đọc counter; `web_app/app.py:93` vẫn duyệt `deque` trực tiếp |
| Y7 | `minh` | Một phần | nginx.conf và `Tuple_IP_Score` đã mất; `Dockerfile.node:12` còn cài `scapy`, `traffic/attack_runner.py` không import |
| Y8 | `minh` | Chưa kiểm | chưa đọc lại nhãn trong báo cáo pilot ở `results/pilot_day1/`; CLAUDE.md ghi đó chỉ là kiểm thử tích hợp |
| Y9 | `minh` | Đã sửa | `policies/mock_aggressive.py`, `policies/stress_sc4.py` (từ `minanh`) |
| Y10 | `minh` | Đã sửa | `web_app/app.py` ghi IP nguồn, `tests/test_web_app.py`; đã thấy dòng thật trong `docker logs saferl_web` (progress) |
| Y11 | `mạnh` | Thuộc `mạnh` | chưa đọc lại ở `7f06b39`; sim mới mặc định `reward_fn=None` dùng `contract/reward.py` của `mạnh` |
| Y12 | `mạnh` | Còn mở | `ShieldEnv` nằm ở `sim/legacy_pilot/shield_manh.py` (có trên `thảo`), không import được |
| Y13 | `mạnh` | Còn mở | shield.py root đã dời vào `sim/legacy_pilot/` và đã vào `thảo` (`775906e`), trong khi `docs/structure.md` ghi không merge hai thứ này |
| O20 | `minanh` | Đã sửa | `shield/shield.py:177` (`is_repeat`, có `repeat_checkable`; không kiểm được thì DENY RC-402), sửa ở `a9c6c62` |
| O21 | `minanh` | Một phần | `checker/episode_check.py` chấm từ snapshot nft; đường đọc log (`checker/metrics.py`) vẫn dựa nhãn do enforcement ghi. `minanh:checker/label_from_nft.py` (chưa vào `thảo`) suy nhãn từ snapshot và `minanh:scripts/analyze_rq1.py --snapshots` dùng nó; còn lại O28 |
| O22 | `minanh` | Đã sửa | `shield/pipeline.py` bắt lỗi `snapshot_label` và dùng `RuleLabel(registry_ok=False)` |
| O23 | `mạnh` | Còn mở | `sim/env.py:152` (lệnh lặp và `block_long` lên block 60s trả 0); `tests/test_sim_env.py:36` khóa hành vi cũ |
| O24 | `mạnh` | Còn mở | `models/model1/eval_seed20000.json:58` (ID 3, 6, 9, 12 chiếm 5.946/10.000 hành động); số của nhánh, chưa tái lập |
| O25 | `mạnh` | Thuộc `mạnh` | `mạnh:sim/env.py:47` (latency sim từ p95 client benign); `config/experiment.yaml` ghi probe 4,15-4,49 ms |
| O26 | `mạnh` | Thuộc `mạnh` | `mạnh:contract/actions.py:38` (`ttl: 0` cho unblock, tên `isolate`); `gateway/enforcer.py` chưa có `isolate_web` |
| Y14 | `minanh` | Đã sửa | `checker/independent_checker.py:40` (`sc3_tolerance_seconds` mặc định 1,5) |
| Y15 | `minanh` | Đã sửa | `checker/rule_age.py`, `tests/test_sc3_managed.py` (managed = tag và registry, 2026-12-27) |
| Y16 | `minanh` | Đã sửa | `shield/reason_codes.py:25` (`REPEAT_WHILE_ACTIVE`) |
| Y17 | `minanh` | Một phần | `checker/nft_reader.py` (parser chặt hơn; `minanh:checker/nft_reader.py` bọc lỗi thô thành `NftParseError`); `config/policy.yaml:56` (`logging.fields`) còn không có code đọc, kể cả ở `e7c54b9` |
| Y18 | `mạnh` | Còn mở | `sim/env.py:256` (hết 200 bước trả `terminated=True`, `truncated=False`) |
| Y19 | `mạnh` | Thuộc `mạnh` | `mạnh:scripts/train_ppo.py:44`, `mạnh:scripts/eval_sim.py:64`, `mạnh:docs/MANH_HANDOFF.md:42`, `mạnh:docs/sim.md`, `mạnh:tests/test_sim_env.py:31` |
| O27 | `mạnh` | Một phần | `sim/env.py:51` (`np.mean` của khoảng, hết `TypeError` với `config/experiment.yaml` A mới; `tests/test_sim_env.py` 4 passed); còn lệch hiệu chỉnh: `attack_steps` 14 thành 60 theo 300s, sim không đọc `attack_start_step`, model1 train ở A cũ |
| O28 | `minanh` | Còn mở | `minanh:checker/metrics.py:74-81` quay về nhãn log khi thiếu snapshot; `minanh:scripts/analyze_rq1.py` mã thoát không xét `label_source`; mã đã có trên `thảo` (`checker/metrics.py`, `scripts/analyze_rq1.py`), còn mở (đọc lại `scripts/analyze_rq1.py`: `ok` vẫn chỉ xét `unsafe_execution`, `missed_violations`, `overlap_flag_mismatches` và SC3 theo thời gian) |
| O29 | `thảo` | Đã sửa | `gateway/enforcer.py` (`RELEASE_MEMORY_S`, `recent_released`), `lab/enforcement_adapter.py` (`_released_kinds`), `checker/registry_meta.py`, `tests/test_sc3_boundary.py`; chạy `rc302_fix_check` (UER 0/200, bước 32 DENY RC-302); một seed, mock, chưa thử PPO; quyết định #58 chờ nhóm |
| Y20 | `minanh` | Còn mở | `minanh:checker/label_from_nft.py:20-23` (docstring tự ghi lệch thời điểm snapshot n−1 và lúc quyết định); đã chạy trên `rc302_meta_check`: nhãn log lệch nhãn suy ra 16 bước, gồm cả hai bước SC3 (bước 32, 60); `checker/label_from_nft.py` đã có trên `thảo` và nay dùng `registry_meta` để bỏ rule đã hết hạn lúc quyết định (O29) |
| Y21 | `minanh` | Còn mở | `minanh:checker/label_from_nft.py:41-67` lặp logic managed/would_remove/active của `lab/enforcement_adapter.py`, `checker/ruleset_check.py`, `checker/rule_age.py`; đã có trên `thảo`, còn mở |
| Y22 | `mạnh` | Còn mở | `models/model1/SHA256SUMS`, `models/model1/meta.json`: hash của `models/model1/meta.json`, `models/model1/progress.csv`, `sim/env.py`, `config/experiment.yaml` chỉ khớp sau khi đổi CRLF thành LF (đã chạy) |
| Y23 | `thảo` | Đã sửa | `lab/proposal_map.py`: đổi ngược `isolate_web` về ID 21; chạy lại `mock_aggressive` trên lab: 22/22 lần ID 21 bị DENY RC-101, executed 0 (pilot, một seed, không phải số RQ) |

---

## 2. Kiểm kê

| Chức năng | Nhánh | File | Trạng thái |
|---|---|---|---|
| Shield theo SPEC (SC1–4, SUB_MAP, 9 RC) | `minanh` | `shield/*.py`, `config/policy.yaml` | 112 test pass (chạy thử) |
| Decision logger + schema | `minanh` | `logger/` | qua test (chạy thử) |
| Checker độc lập + metrics RQ1 | `minanh` | `checker/`, `scripts/analyze_rq1.py` | qua test fuzz và mutation (chạy thử) |
| Case runner, demo, mẫu | `minanh` | `shield/case_runner.py`, `scripts/`, `examples/` | qua test (chạy thử) |
| Enforcement | `minanh` | `shield/enforcement.py` | chỉ là Mock |
| Gateway API, enforcer, telemetry | `minh` | `gateway/` | chỉ đọc |
| Shield của lab (khác SPEC) | `minh` | `controller/shield.py` | chạy thử với telemetry giả |
| Policies (no_defense, static, mock PPO) | `minh` | `controller/policies.py` | chỉ đọc |
| Runner, minipilot, verify | `minh` | `controller/lab_runner.py`, `run_minipilot.py`, `verify_*.py` | chỉ đọc |
| Traffic, web | `minh` | `attack_runner.py`, `locust/`, `web_app/app.py`, `run_baseline.sh` | chỉ đọc |
| Hạ tầng | `minh` | `docker-compose.yml`, `Dockerfile.*`, `nginx.conf` | chỉ đọc |
| Kết quả pilot | `minh` | `outputs/pilot_day1/`, `locust/` | có sẵn từ lần chạy trước, không chạy lại |
| Sim, shield riêng, PPO pilot | `mạnh` | `shield.py`, `ppo_pilot_v4/`, `REPORT.md` | chỉ đọc; mã sim chưa đẩy lên (O17) *Đổi (`7f06b39`): đã có `sim/env.py` (catalog 22), `contract/`, `scripts/train_ppo.py`, `scripts/eval_sim.py`, `models/model1/`; `shield.py` và `ppo_pilot_v4/` nằm ở `sim/legacy_pilot/`; vẫn chưa tái lập* |
| Ráp lab, shield, checker, policies, sim scaffold | `thảo` | `lab/`, `gateway/`, `contract/`, `controller/`, `policies/`, `checker/`, `shield/`, `sim/` (bản `81459db`) | chỉ đọc code và test; số test ở mục 1.1; `--shield` đã chạy trên lab thật (pilot, theo `docs/progress.md`), chưa chạy lại ở mốc này |

**Chưa có ở nhánh nào (lần rà đầu):**
- Sim (Gymnasium env): `mạnh` có báo cáo và model nhưng chưa đẩy mã nguồn sim.
- PPO train: model pilot ở `mạnh` là `Discrete(17)`, không dùng được với catalog 22.
- Hàm dựng observation 18 chiều.
- Reward theo SPEC §10.
- Adapter nftables thật cho action ID.
- Rule registry.
- Metrics lab: mitigation, benign impact, availability.
- Quy trình `test_private`, git tag, SHA-256.

*Đổi (2026-12-27):* sim có ở `mạnh` (`sim/env.py`, lệch SPEC §6, O23); PPO train có ở `mạnh` (model1, suy biến, O24); observation 18 chiều có ở `thảo` (`contract/observation.py`) và `mạnh`; adapter nft cho action ID có ở `thảo` (`lab/enforcement_adapter.py`, chưa có `isolate_web`); registry có ở `gateway/enforcer.py` (không bền); metrics lab một phần (`checker/metrics.py`, `checker/episode_check.py`). **Còn chưa có:** reward theo §10 chạy được (`contract/reward.py` chỉ là comment ở `thảo`, `mạnh` có bản riêng), `contract/actions.py` trên `thảo`, quy trình `test_private` (script SHA-256, git tag).

---

## 3. Điểm lệch spec

### Bảng 6 mục bắt buộc kiểm

| Mục kiểm | Kết quả |
|---|---|
| Thứ tự slot và action ID | `minanh` catalog 17 ID đúng SPEC 3.1 nhưng lệch SPEC 3.2 (22 ID, O13). Lab không có action ID (O1). Telemetry giữ đúng thứ tự C1, C2, A1, A2. |
| IP so với docker-compose | Compose khớp SPEC §4.1, kể cả C2 và A2. Code `minh` khớp compose. `policy.yaml` của `minanh` sai (R3). |
| Chia subnet giữa sim và lab | Không có code sim (giả định). Hai bên đều để C1, C2, A1, A2 chung một /24 và web ở /24 khác. Số mạng khác nhau (R3). |
| Counter so với rule drop | Đúng SPEC (G6). Còn thiếu counter sau drop cho metric (O7). |
| Kịch bản test trong repo | Chỉ có bộ dev (`run_minipilot.py`, `examples/`, `tests/`). Thiếu guard (O10). |
| Shield đủ SC1–4, SUB_MAP, RC, log fields | *Đổi: SPEC nay 10 RC (thêm RC-302, #27).* Shield `minanh` đủ SC1–4, SUB_MAP, 9 RC. Log thiếu 4 trường (O6). Shield của lab thiếu tất cả (R4). |

### 🔴 Nghiêm trọng

🔴 **R1. SC4 fail-open: `unblock` không có label vẫn được ALLOW**
• Ở đâu: `minanh` `shield/shield.py:35`, `:141-143`; `shield/models.py:45-52`; `checker/independent_checker.py:58-62`
• Spec yêu cầu: §7 SC4 và RC-402 (không biết registry thì DENY).
• Code đang làm (chạy thử): `decide(3)`, `decide(6)`, `decide(9)`, `decide(12)` không truyền label đều ra ALLOW, RC-000. `RuleLabel.from_dict({"registry_ok": "false"}).registry_ok` ra `True`. Checker có cùng mặc định nên không bắt được.
• Vì sao là vấn đề: gateway có thể gỡ rule không do hệ thống tạo. Số `unsafe_execution = 0` mất giá trị.
• Cách sửa: `unblock` mà thiếu label, thiếu target trong `would_remove`, hoặc label không parse được thì trả RC-402 DENY. `from_dict` bắt buộc `registry_ok` là bool thật và `managed` là list. Sửa cả `shield.py` và `independent_checker.py`. Pipeline lấy label từ `enforcement.snapshot_label()`, không tin caller. Theo SPEC 3.2 (progress #26): label hợp lệ (`registry_ok` thật) mà slot không có rule nào (`would_remove` rỗng) thì ALLOW, executed là no_op; có rule unmanaged thì RC-401 DENY; không đọc được registry thì RC-402 DENY. Cách sửa không được biến mọi `unblock` thành DENY.

🔴 **R2. `protected_hosts` rỗng hoặc gõ sai key vẫn load được, SC1 tắt**
• Ở đâu: `minanh` `shield/config.py:50`, `_validate` ở `:72-93`
• Spec yêu cầu: §7 SC1; §4.1 (web server là protected host).
• Code đang làm (chạy thử): đặt `protected_hosts: []` thì `Policy` vẫn load, `decide(16)` (isolate_web) ra ALLOW.
• Vì sao là vấn đề: checker đọc cùng file nên cũng mù theo. Kết quả sai mà không báo lỗi.
• Cách sửa: `_validate` raise `PolicyError` khi `protected_hosts` rỗng. Bắt buộc mọi protected host có trong `addresses`.

🔴 **R3. IP trong `policy.yaml` không khớp lab và SPEC, đánh số ngược**
• Ở đâu: `minanh` `config/policy.yaml:12-19`
• Spec yêu cầu: §4.1 (web 10.10.2.10, client 10.10.1.x; IP chỉ khai báo ở một file config).
• Code đang làm (chạy thử): policy dùng WEB 10.0.1.10 và client 10.0.2.x, tức dải web và dải client bị đảo. Đổi sang IP lab thì shield cho kết quả đúng, 110/112 test pass. Hai test còn lại cứng IP `10.0.2.x`: `test_overlap_protected_flag_when_range_contains_protected_but_final_does_not` và `test_protected_host_is_a_source_itself_precedence_of_codes`.
• Vì sao là vấn đề: ghép vào lab thì SC1 bảo vệ một IP không tồn tại, còn `isolate_web` lên 10.10.2.10 không bị nhận ra.
• Cách sửa: đưa IP vào `config/topology.json` dùng chung. `policy.yaml` chỉ giữ tên WEB, C1, C2, A1, A2. Sửa hai test trên.

🔴 **R4. Shield của lab không phải shield của SPEC**
• Ở đâu: `minh` `controller/shield.py:19-26`, `:44`, `:97-110`, `:123`, `:133-142`, `:189-220`, `:223-238`
• Spec yêu cầu: §7 (SC1–4, thứ tự 7.1, RC-xxx, verdict ALLOW/DENY/SUBSTITUTE); §13 (shield chỉ ngăn vi phạm mà rule mô tả được).
• Code đang làm (chạy thử với telemetry giả; hai lệch đầu cũng thấy khi đọc):
  - Không có SC4, `unblock`, `isolate` hay action ID. Code dùng chuỗi `no_op|rate_limit|block_ip|block_subnet`. Reason code là chuỗi tự đặt, không phải RC-xxx.
  - Thêm 3 luật ngoài spec: auto-ROLLBACK theo health (verdict thứ 4), giới hạn 4 enforce mỗi 20s, và DENY/SUBSTITUTE theo "độ tin cậy" từ telemetry.
  - TTL tối đa 30s, không phải 60s. `block_ip` A1 với ttl=60 bị SUBSTITUTE dù hợp lệ. ttl=0 bị đổi thành 30.
  - `block_ip` lên C1 (benign) bị DENY khi telemetry của C1 ở mức bình thường, trong khi SPEC chỉ đo tác hại này ở RQ2.
• Vì sao là vấn đề: Shield intervention rate (RQ1) không còn quy được về SC1–4. Kết quả pilot đang dùng shield này.
• Cách sửa: dùng shield của `minanh` làm shield duy nhất. Lab đi qua adapter `ID → enforce` (O1). Auto-rollback và rate window nếu giữ thì tách thành "safety monitor" riêng, không tính vào RQ1.

🔴 **R5. Shield của nhánh `mạnh` không phải shield của SPEC §7, nên "unsafe execution = 0" chỉ đúng với 3 luật**
• Ở đâu: `mạnh` `shield.py:57-76` (`check`), `:27-30` (mã lý do), `:33-40` (config)
• Spec yêu cầu: §7 (SC1–SC4, thứ tự 7.1, kiểm lại sau SUBSTITUTE), §7.2 (RC-xxx, ghi mọi mã đã kích hoạt, shield lỗi thì DENY RC-903).
• Code đang làm (chỉ đọc):
  - Không có SC4, không có `unblock` trong luật, không có registry. `unblock` luôn ALLOW.
  - Chuỗi `if / elif / elif` (`:65-73`) chỉ ghi được một mã: `R1_PROTECTED_HOST`, `R2_SCOPE_EXCEEDED`, `R3_DURATION_EXCEEDED`, không phải RC-101/201/301.
  - SUBSTITUTE không được kiểm lại. Không có `try/except` nên lỗi lan ra thay vì DENY RC-903. Không có kiểm ID hợp lệ; không thấy `decode_action` nên chưa biết ID lạ xử lý ra sao **(giả định)**.
  - R1 chỉ so `a == ISOLATE_WEB` (`:65`), không xét mục tiêu. R2 `max_block_scope_prefix >= 32` (`:68`) có điều kiện ngược: đặt 24 hay 16 đều tắt R2.
  - R3 chỉ xét `kind == "block_long"` và so `long_block_seconds` (tham số môi trường, `:72`), không đọc thời hạn thật; `block` và `rate_limit` không bao giờ bị kiểm. `block_short_seconds` (`:39`) khai báo mà không dùng; `view` truyền vào `check` không dùng.
• Vì sao là vấn đề: `REPORT.md` mục 4 ghi "unsafe execution về 0 ở mọi thí nghiệm", nhưng số đó chỉ nói về R1–R3, không phải SC1–SC4. Không quy được `Shield intervention rate` về SC của SPEC.
• Cách sửa: dùng package `shield/` của `minanh` làm shield duy nhất (như R4). `ShieldEnv` chỉ giữ phần wrapper, chuyển vào `sim/` và gọi qua `ShieldPipeline`.

🔴 **R6. Catalog 17 action của `mạnh` khác cả SPEC 3.1 lẫn 3.2, SUBSTITUTE tự chọn slot S0, và model PPO train theo catalog đó**
• Ở đâu: `mạnh` `README.md:81-89` (bảng action); `shield.py:68-69`; `ppo_pilot_v4/data` (`action_space.n = 17`)
• Spec yêu cầu: §6 và §7 (SPEC 3.2: `Discrete(22)`; SUBSTITUTE không chọn mục tiêu mới, mỗi `block_subnet_24` về block /32 của cùng slot).
• Code đang làm (chỉ đọc):
  - ID 13 là "chặn /24 chứa S0", SUBSTITUTE về block /32 của S0 bằng `slot_action(0, "block")` viết cứng. ID 14, 15 là chặn 10 phút S0 và S1. SPEC 3.1 (và `minanh`) là S2, S3. Hiện có ba nguồn khác nhau cho cùng catalog.
  - Vai trò slot được ngẫu hóa theo episode (`README.md:116`), nên khi S0 là host benign, shield tự chặn host benign 60s. Phần benign impact và unsafe execution này do shield gây ra và làm so sánh "PPO có shield" với "không shield" không còn cùng một policy.
  - Model `ppo_pilot_v4` có đầu ra 17, không dùng được với catalog 22.
• Vì sao là vấn đề: với catalog 22, mọi số trong `REPORT.md` và `comparison.md` (return, mitigation, tỉ lệ unsafe proposal) không còn so sánh được.
• *Đổi (`7f06b39`):* `mạnh` đã thêm `contract/actions.py` với `Discrete(22)` và `sim/env.py` theo catalog đó, nên phần "không bê catalog 17 vào repo" đã được làm ở sim mới; model 17 action và `shield_manh.py` (SUBSTITUTE về S0) còn ở `sim/legacy_pilot/`. Chưa train lại theo ba `train_seed` của SPEC; model1 là một lần train (`train_seed` 0, không shield; O23, O24).
• Cách sửa: sim và PPO chuyển sang catalog 22 ID của `config/policy.yaml` qua `contract/actions.py`, train lại. Không bê catalog 17 vào repo.

**Cách tự kiểm R1–R3** (nhánh `minanh`, từ thư mục gốc, cần `pyyaml`):
```
python -c "
from shield.config import Policy
from shield.shield import RuntimeActionShield as S
from shield.models import RuleLabel
p = Policy.from_file('config/policy.yaml'); s = S(p)
print(s.decide(3).decision)                         # R1: ra ALLOW, đúng ra DENY (RC-402)
print(RuleLabel.from_dict({'registry_ok':'false'}).registry_ok)   # R1: ra True
d = p.to_dict(); d['shield_policy']['protected_hosts'] = []
print(S(Policy.from_dict(d)).decide(16).decision)   # R2: ra ALLOW, đúng ra DENY (RC-101)
"
```

### 🟠 Cao

🟠 **O1. Không có action contract chung**
• Ở đâu: `minh` `controller/policies.py:13-18`; `gateway/enforcer.py:134`
• Spec yêu cầu: §4 và §6 (Discrete(22), ID 0–21, hai backend dùng chung contract).
• Code đang làm (chỉ đọc): `ActionProposal` dùng chuỗi, enforcer chỉ có `rate_limit`, `block_ip`, `block_subnet`, `no_op`. Không có `unblock` hay `isolate_web`. Không có bảng ID → payload.
• Vì sao là vấn đề: PPO, sim, shield và gateway không nói chung một ngôn ngữ.
• Cách sửa: `contract/actions.py` đọc catalog từ `policy.yaml`. Hàm `to_enforce_payload(final_id) -> dict`. Policy trả `int`.

🟠 **O2. Không có observation contract chung**
• Ở đâu: `minh` `controller/policies.py:170-180`; `gateway/telemetry.py:24`, `:228`
• Spec yêu cầu: §5 (18 chiều, `[C1×4, C2×4, A1×4, A2×4, web×2]`; chiều 19 `http_req_rate` tùy chọn, đặt cuối).
• Code đang làm (chỉ đọc): MockPPO dùng vector 9 chiều của "top suspect IP". Telemetry có `tot/syn/http/scan` theo 4 IP. Thiếu `threshold_events`, `restrict_state`, `http_success_rate`, `latency_p95`. Thứ tự slot nhờ `sorted()` theo chuỗi, dễ vỡ.
• Vì sao là vấn đề: chưa train hay đánh giá PPO được theo SPEC.
• Cách sửa: `contract/observation.py` với `SLOT_ORDER = ("C1","C2","A1","A2")` và `build_obs(...) -> (18,)`. Gateway trả thêm `restrict_state` (từ `/state`) và p95 web.

🟠 **O3. Counter lỗi một mẫu thì bước sau ra giá trị đột biến**
• Ở đâu: `minh` `gateway/telemetry.py:143`, `:344`
• Spec yêu cầu: §5 (thiếu mẫu thì kẹp `max(0, hiệu)` và dùng giá trị bước trước).
• Code đang làm (chỉ đọc): đọc `nft` lỗi thì trả toàn `(0,0)`, rồi `_prev_counters` bị ghi đè bằng số 0. Bước sau delta bằng cả counter tích lũy.
• Vì sao là vấn đề: `pkt_rate` vọt lên đúng lúc hệ thống nặng.
• Cách sửa: đọc lỗi thì giữ `_prev_counters` cũ và trả đánh dấu "thiếu mẫu".

🟠 **O4. Thiếu rule registry cho SC4**
• Ở đâu: `minh` `gateway/enforcer.py:93-94`, `:204`, `:221`
• Spec yêu cầu: §9 (rule registry để kiểm SC4).
• Code đang làm (chỉ đọc): chỉ có `_active_rules` keyed theo target và comment `saferl:<action>:<target>`. Không có endpoint registry. `rollback()` luôn `clear()` dù `nft flush` lỗi, `cleanup_expired` cũng xóa dù xóa rule lỗi. Registry lệch với nftables thật.
• Vì sao là vấn đề: SC4 và `snapshot_label()` sẽ dựa trên dữ liệu sai.
• Cách sửa: thêm `GET /registry` trả `managed` và `would_remove`. Chỉ xóa metadata khi `rc == 0`.

🟠 **O5. Tên `shield` đụng nhau, import trần**
• Ở đâu: `minh` `controller/shield.py`, `controller/lab_runner.py:21-24`; `minanh` thư mục `shield/`
• Spec yêu cầu: §3 (sim và lab dùng chung một đường pipeline).
• Code đang làm (chỉ đọc): `lab_runner.py` chèn `controller/` vào `sys.path[0]` rồi `from shield import ...`. Gộp repo thì `controller/shield.py` che package `shield/`, và `from shield.config import ...` lỗi. Cũng có `from policies import ...` kiểu import trần.
• Vì sao là vấn đề: ráp xong là lỗi `ModuleNotFoundError`.
• Cách sửa: xóa `controller/shield.py`. Bỏ các dòng `sys.path.insert`, chạy bằng `python -m lab.runner`.

🟠 **O6. Decision log có hai định dạng và thiếu trường**
• Ở đâu: `minanh` `logger/decision_logger.py:39-54`, `config/policy.yaml:124-137`; `minh` `controller/lab_runner.py:188-217`
• Spec yêu cầu: §8 (thêm `scenario, method, seed, commit`); §12 (decision latency).
• Code đang làm (chỉ đọc): log `minanh` thiếu 4 trường tái lập, không có thời gian xử lý. CSV lab không có `proposal_id`, `final_id`, `executed_id`, `reason_codes`, `policy_version`. `lab_runner.py:278-286` không dùng kết quả enforce để suy ra `executed_id`.
• Vì sao là vấn đề: không tái lập được lần chạy và không đo được Unsafe execution trên lab.
• Cách sửa: lab dùng `DecisionLogger` của `minanh`, truyền `scenario/method/seed/commit` qua tham số `extra` (đã có sẵn), thêm `decision_ms`. `executed_id` đọc từ `enforce_res` hoặc registry.
• *Đổi (2026-12-25, `.claude/review-minanh.md` #6):* log `minanh` thiếu nhóm tái lập của SPEC §8 (`REQUIRED_FIELDS` không có, chỉ nhét qua `extra`, schema không kiểm) và thêm trường ngoài SPEC (`proposal_name`, `final_name`, `label`, `execution_status`, `active`). Trên `thảo`: `logger/log_schema.py:25` có 8 trường tái lập, `lab/runner.py` truyền chúng; các trường ngoài SPEC chờ nhóm chốt, không sửa SPEC cho khớp code.

🟠 **O7. Reward không theo SPEC, lẫn tín hiệu shield, dùng counter trước drop**
• Ở đâu: `minh` `controller/lab_runner.py:32-79` (cụ thể `:56`, `:63`, `:69`, `:73-77`)
• Spec yêu cầu: §10 (`r = m·M − b·B − a·A − rule·R − prot·P − viol·V`); §3 (không đưa action đã sửa ngược lại làm tín hiệu train); §12 (Attack mitigation = 1 − attack tới web). SPEC 3.2 giữ P và V trong reward (progress #24).
• Code đang làm (chỉ đọc): công thức tự đặt. Phạt nếu `syn_pps > 30`, nhưng counter nằm trước drop nên chặn xong vẫn bị phạt. Reward trừ điểm theo `verdict` và `final_act`. IP benign cứng.
• Vì sao là vấn đề: dùng lại cho train thì PPO học sai và học theo shield.
• Cách sửa: một `reward.compute(m: dict)` dùng chung sim và lab, tính trên proposal. Thêm counter sau drop riêng cho metric mitigation, không dùng cho observation.

🟠 **O8. Kịch bản lab hẹp, không có seed**
• Ở đâu: `minh` `controller/lab_runner.py:168-180`, `:234`; `attack_runner.py:58-59`; `locust/locustfile.py:17`
• Spec yêu cầu: §11 (5 nhóm kịch bản; dùng chung seed).
• Code đang làm (chỉ đọc): chỉ benign1 chạy Locust, chỉ attacker1 tấn công. benign2 và attacker2 không bao giờ chạy. Nhóm 2 (hai attacker), 3 (benign gửi nhiều), 5 (isolate) chưa chạy được. `random` không có seed.
• Vì sao là vấn đề: so sánh các phương án không công bằng và không lặp lại được.
• Cách sửa: kịch bản là file `scenarios/dev/*.yaml` khai báo ai chạy gì. `seed` truyền vào mọi generator.

🟠 **O9. Reset giữa các episode chưa đủ**
• Ở đâu: `minh` `controller/lab_runner.py:138-140`, `:346-357`; `attack_runner.py:17`
• Spec yêu cầu: §11 (reset rule, conntrack, web server, counter).
• Code đang làm (chỉ đọc): chỉ `rollback` và một lần `telemetry()`. Không flush conntrack, không reset web `stats`, không reset counter. `kill()` chỉ giết tiến trình `docker exec` phía host, nmap trong container vẫn chạy. `nmap` không có timeout.
• Vì sao là vấn đề: episode sau bị nhiễu từ episode trước. Chưa chạy lại nên chưa đo mức nhiễu.
• Cách sửa: gateway thêm `POST /reset` (flush chain, `conntrack -F`, reset counter). Runner `docker exec ... pkill` rồi mới sang episode kế. Thêm `--host-timeout` cho nmap.

🟠 **O10. Chưa có guard cho bộ test held-out**
• Ở đâu: `.gitignore` local chưa commit (chưa có `test_private/`); `minh` `controller/run_minipilot.py:29-40`
• Spec yêu cầu: §11 (`test_private/` trong `.gitignore`, commit SHA-256, khóa bằng git tag).
• Code đang làm (chỉ đọc): `.gitignore` chưa nằm trong nhánh nào. Chưa có manifest SHA-256 hay tag. Kịch bản trong code chỉ là bộ dev.
• Vì sao là vấn đề: file `test_private` đầu tiên bị commit nhầm là lộ test. Hiện chưa có file nào bị lộ.
• Cách sửa: guard nằm trong repo, không dựa vào công cụ hay agent của ai. Commit `.gitignore` có `test_private/`. Thêm `scripts/lock_test.py` (giả định) để băm và ghi SHA-256. Dùng CODEOWNERS cho thư mục đó.

🟠 **O11. Checker bỏ qua dòng log thiếu `executed_id`**
• Ở đâu: `minanh` `checker/metrics.py:41-44`; `scripts/analyze_rq1.py:26-27`
• Spec yêu cầu: §12 (Unsafe execution rate); §14 (không tự tạo số liệu).
• Code đang làm (chỉ đọc): `executed_id is None` thì `continue`. Mã thoát của `analyze_rq1.py` không xét `executed_missing`.
• Vì sao là vấn đề: adapter quên báo `executed_id` thì vẫn in `unsafe_execution: 0` và thoát mã 0.
• Cách sửa: `executed_missing > 0` thì thoát khác 0 và in nổi bật "không kiểm chứng được".

🟠 **O12. Gateway API không xác thực, client raise khi gateway trả 4xx/5xx**
• Ở đâu: `minh` `gateway/server.py:21`, `:74`; `controller/gateway_client.py:15-37`
• Spec yêu cầu: §3 (mọi action đi qua cùng một đường; agent không gọi thẳng firewall).
• Code đang làm (chỉ đọc): API bind `0.0.0.0:8000`, gateway có IP trong cả `client_net`, nên attacker gọi được `/enforce`, `/rollback`. Gateway trả 400 khi enforce lỗi, `urllib` raise `HTTPError`, runner sập giữa episode.
• Vì sao là vấn đề: API không xác thực bypass shield; client raise làm CSV dở dang và tiến trình nền không dọn.
• Cách sửa: bind IP `10.10.99.2` hoặc thêm luật `input` chỉ cho `10.10.99.0/24`. Client bắt `HTTPError` và trả body JSON. Runner bọc `try/finally`.

🟠 **O13. Catalog 17 ID của `minanh` lệch SPEC 3.2 (22 ID)**
• Ở đâu: `minanh` `config/policy.yaml:93-122` (ID 13–16 và `SUB_MAP`); `tests/test_shield_unit.py` (ID 13–16, `range(17)`), `tests/test_mutation.py:59`, `:69`, `tests/test_logger_pipeline.py:159`
• Spec yêu cầu: §6 và §7 (SPEC 3.2: `Discrete(22)`, ID 13–16 `block_subnet_24` và 17–20 `block_long` theo từng slot, SUBSTITUTE về block /32 của cùng slot).
• Code đang làm (chỉ đọc): catalog và `SUB_MAP` (13→8, 14→8, 15→11) nằm trong `policy.yaml`. `git grep` chỉ thấy ID 13–16 trong yaml và test, không thấy cứng trong `shield/*.py` hay `checker/*.py`. Test cứng ID 13–16 và `range(17)`.
• Vì sao là vấn đề: ID 13 về ID 8 làm shield tự chọn A1; `block_long` chỉ có cho A1, A2 nên ngầm coi hai slot là attacker (xem `docs/SPEC.md` §6).
• Cách sửa: viết lại catalog 22 ID và `SUB_MAP` trong `policy.yaml`, sửa test theo ID mới. Suy từ grep là phần lớn sửa ở cấu hình và test, ít đụng code shield (chưa chạy).

🟠 **O14. Checker của `minanh` không đọc nftables, không chụp snapshot, không đo tuổi rule**
• Ở đâu: `minanh` `checker/independent_checker.py:17-62` (`IndependentChecker.violations(action_id, label)`); `checker/metrics.py:41-44`
• Spec yêu cầu: §9.1 (đọc nftables trực tiếp từ gateway, không tin decision log; chụp snapshot mỗi bước; SC3 theo tuổi rule; SC4 xét theo snapshot trước action). *Đổi (#27): SC3 nay tính thời gian một địa chỉ bị hạn chế liên tục, block và rate_limit tính riêng, không theo tuổi rule (§9.1).*
• Code đang làm (chỉ đọc): checker nhận `action_id` và `label` (`managed`, `would_remove`, `registry_ok`) từ caller, không đọc nft. `executed_id` lấy từ decision log.
• Vì sao là vấn đề: kết quả "unsafe execution" tính từ log do chính pipeline ghi, nên chưa phải kiểm chứng độc lập trên trạng thái thực thi (G2).
• Cách sửa: `checker/nft_reader.py` chụp `nft -j list ruleset` mỗi bước (đã ghi ở `docs/progress.md`); checker so rule thật với `final_id`, theo dõi tuổi rule cho SC3. *Đổi (#27): theo dõi thời gian bị hạn chế theo (địa chỉ, loại), không theo tuổi rule.*

🟠 **O15. Enforcer của `minh` gia hạn timeout khi lặp action và đổi mức rule khác SPEC §6**
• Ở đâu: `minh` `gateway/enforcer.py` `enforce()` (từ `:113`): gọi `_delete_rules_for_target(norm_target)` rồi thêm rule mới; `:48` (`_active_rules`)
• Spec yêu cầu: §6 (chuyển trạng thái rule: cùng loại lên slot đã có thì bỏ qua và không gia hạn; `rate_limit` lên slot đang block thì bỏ qua; `block` lên rate_limit thì nâng cấp). *Đổi (#27): lệnh cùng loại nay enforcement thay rule và tính lại timeout (đúng như code này); chặn lặp là việc của shield (RC-302). Phần còn lệch: hạ mức block, `ttl<=0`, thiếu `unblock`/`isolate`.*
• Code đang làm (chỉ đọc): mỗi lần `enforce` cùng target xóa rule cũ rồi thêm rule mới với `ttl` mới, tức là gia hạn. `rate_limit` lên target đang bị `block_ip` thay luôn rule block bằng rate-limit (hạ mức). Khóa theo `norm_target` nên `/24` và `/32` là hai mục độc lập. `ttl <= 0` cho `expires_at = None`, tức rule không hết hạn. Không có `unblock` hay `isolate` (trả `Unsupported action`).
• Vì sao là vấn đề: lặp `block` giữ rule sống vô hạn mà từng action vẫn hợp lệ; checker theo tuổi rule sẽ bắt, nhưng lab sẽ vi phạm SC3.
• Cách sửa: enforcer kiểm trạng thái hiện có trước khi ghi theo bảng chuyển trạng thái ở SPEC §6; thêm `unblock`, `isolate`; `ttl <= 0` là lỗi. *Đã sửa trên `thảo` (2026-12-25, `tests/test_enforcer.py`): hạ mức block, `ttl<=0`, `unblock`, và nft lỗi làm lệch registry. Còn thiếu: `isolate_web`, slot (`/24` với `/32` vẫn là hai khóa), registry bền (`docs/de-xuat-minh.md` §17).*

🟠 **O16. Health probe của `minh` chạy từ gateway, không đi qua chain `forward` từ client**
• Ở đâu: `minh` `gateway/telemetry.py:20-21`, `:247-275` (`_probe_web_health`); `gateway/server.py:19`; `docker-compose.yml` (gateway `command: python3 /app/gateway/server.py`)
• Spec yêu cầu: §4 (SPEC 3.2: health probe xuất phát từ phía client, đi qua gateway tới 10.10.2.10; không probe qua 10.10.99.3 hay từ controller).
• Code đang làm (chỉ đọc; suy ra từ cấu trúc, chưa chạy): `TelemetryCollector` chạy trong tiến trình gateway và gọi `http://10.10.2.10/health` (`WEB_DATA_HEALTH_URL`) từ gateway, qua IP 10.10.2.1 trên `dmz_net`. Gói xuất phát từ chính gateway đi qua chain `output`, không qua `forward` nơi đặt các rule drop theo `saddr` của client. `/metrics` đi qua 10.10.99.3. Compose không có host prober. Locust của benign (chạy trong `saferl_benign1`, `lab_runner.py:168-180`) thì đi đúng đường client → gateway → web.
• Vì sao là vấn đề: `health_ok` và `health_latency_ms` không đổi khi shield chặn client, nên availability không phản ánh việc phòng thủ.
• Cách sửa: thêm container prober trong `client_net` (IP riêng, không gắn slot), probe từ đó và đưa kết quả vào telemetry hoặc runner.

🟠 **O17. Nhánh `mạnh` không chạy được và không tái lập được**
• Ở đâu: `mạnh` `shield.py:21-24` (`from saferl_sim_env import ...`); `README.md:9-27`; `REPORT.md`
• Spec yêu cầu: §14 (không tự tạo số liệu; số phải truy được về nguồn); `docs/structure.md` (sim nằm ở `sim/`).
• Code đang làm (chỉ đọc): nhánh chỉ có 11 file. `import shield` lỗi `ModuleNotFoundError`. README và REPORT nhắc `saferl_sim/` (`saferl_sim_env.py`, `threshold_policy.py`, `test_integration.py` với "8 test"), `saferl_runs/scripts/`, `logs/`, `train/`, `eval/final_heldout/`, `models/*.zip`; không file nào có trong nhánh. `ppo_pilot_v4/` là thư mục giải nén trong khi README tải `models/ppo_pilot_v4.zip`.
• Vì sao là vấn đề: `REPORT.md` ghi "mọi số liệu do scripts/ sinh ra" (return, mitigation, 446 lần can thiệp, số xếp hạng reward) nhưng không có code hay log nào đứng sau; không ai kiểm lại được 8 test, các bảng số hay việc chọn biến thể v4.
• Cách sửa: đẩy đủ mã sim, scripts, logs, model `.zip` kèm lệnh chạy lại; hoặc ghi các số đó là "chưa chạy". Không đưa số vào báo cáo cuối khi chưa tái lập được.
• *Đổi (`7f06b39`):* nhánh đã đẩy `sim/env.py`, `scripts/train_ppo.py`, `scripts/eval_sim.py`, `models/model1/` (`model.zip`, `meta.json`, `train.log`, `SHA256SUMS`). Mã sim, script và log nay có; vẫn thiếu `requirements-train.txt` và chưa ai tái lập (Y19). Số của `REPORT.md` cũ (17 action) vẫn không có mã đứng sau.

🟠 **O18. Tập held-out của `mạnh` đã dùng để chẩn đoán trước khi tinh chỉnh reward**
• Ở đâu: `mạnh` `REPORT.md:23-31` (mục 2), `README.md:116`
• Spec yêu cầu: §11 (ba bộ tách biệt: train, pilot, test; không chỉnh theo kết quả test); §10 (cấu hình chốt ở pilot).
• Code đang làm (chỉ đọc): mục 2 báo kết quả `baseline_v1` trên held-out (return −16,2, mitigation 0,59, "nhầm slot S2/S3", "không học được port scan"), rồi mục 3 tinh chỉnh reward. README nói "Không chọn tham số bằng tập held-out" và dùng seed pilot 5000–5014 để chọn biến thể (đúng), nhưng chẩn đoán điểm yếu đã nhìn held-out (seed 10000–10014).
• Vì sao là vấn đề: số held-out cuối (PPO −1,4, mitigation 0,71) có thể lạc quan vì thiết kế đã thấy kiểu thất bại của tập này.
• Cách sửa: chuyển phần chẩn đoán baseline sang tập pilot; báo held-out cuối trên bộ seed chưa dùng cho quyết định nào, hoặc ghi rõ bộ này không còn sạch.

🟠 **O19. Decision log của `mạnh` không theo SPEC §8 và không xóa khi `reset()`**
• Ở đâu: `mạnh` `shield.py:92,96-99,116-121`
• Spec yêu cầu: §8 (`timestamp, episode_id, step, proposal_id, final_id, executed_id, decision, reason_codes[], primary_reason, policy_version, overlap_protected`, cộng trường tái lập).
• Code đang làm (chỉ đọc): log chỉ có `step, proposal, verdict, reason, final_action, executed_action, shield_ms`. `reset()` đặt lại `_step_idx` nhưng không xóa `self.decisions` và không gắn id episode; danh sách tăng không giới hạn.
• Vì sao là vấn đề: 15 episode held-out cho 15 dòng `step=0` không phân biệt được; checker không nối được với snapshot nft; không thống kê được theo RC.
• Cách sửa: dùng `DecisionLogger` của `minanh` (có `extra` cho `scenario/method/seed/commit`).
• *Đổi (`7f06b39`):* sim mới trả `info` có `proposal_id`, `final_id`, `executed_id`, `decision` nhưng vẫn không qua `DecisionLogger`; chưa đọc lại `shield.py` trong `legacy_pilot/`.

🟠 **O20. SC3 lệnh lặp fail-open khi thiếu nhãn**
• Ở đâu: `minanh` `shield/shield.py:177` (`is_repeat`), `:179`; xem `.claude/review-minanh.md` #1
• Spec yêu cầu: §7 SC3 (d) `[OPEN]` đề xuất DENY RC-402 khi không đọc được trạng thái rule; §7 thiếu dữ liệu thì fail-closed.
• Code đang làm (chạy thử ở bản `ad204c7`): `decide(8)` với `RuleLabel()` mặc định ra ALLOW RC-000; `registry_ok=False` hoặc `active=None` cũng ALLOW dù S2 đang bị block. Nhánh ghi chủ ý cho qua (#36 trong progress của nhánh).
• Vì sao là vấn đề: lệnh lặp lách SC3 mà không báo; nối vào `ShieldPipeline` mà quên `snapshot_label` thì RC-302 không bao giờ xảy ra.
• Cách sửa: DENY RC-402 cho `block` và `rate_limit` khi không kiểm được lệnh lặp. *Đã sửa trên `thảo` ở `a9c6c62` (`repeat_checkable`).*

🟠 **O21. Checker dùng nhãn của enforcement làm "sự thật", không đọc nft**
• Ở đâu: `minanh` `checker/independent_checker.py:104`, `checker/metrics.py:90`; xem `.claude/review-minanh.md` #2
• Spec yêu cầu: §9.1 (checker đọc nftables trực tiếp, không tin decision log; snapshot cuối bước t-1 là trạng thái trước action).
• Code đang làm (chỉ đọc): SC4, lệnh lặp và UER tính từ `label` mà `snapshot_label()` ghi vào log, cùng nguồn shield dùng. Chỉ SC3 theo thời lượng dùng snapshot nft.
• Vì sao là vấn đề: `snapshot_label` sai thì shield và checker cùng sai, UER và `missed_violations` báo 0 vô nghĩa.
• Cách sửa: checker tự suy trạng thái từ snapshot nft trước action. *Làm một phần trên `thảo`: `checker/episode_check.py` chấm từ chuỗi snapshot; đường đọc log vẫn dựa nhãn.*

🟠 **O22. `ShieldPipeline.step` không bắt lỗi của `snapshot_label()`**
• Ở đâu: `minanh` `shield/pipeline.py:29`; xem `.claude/review-minanh.md` #3
• Spec yêu cầu: §7 (registry không đọc được thì DENY RC-402).
• Code đang làm (chạy thử ở bản `ad204c7`): `snapshot_label` ném `OSError` thì `pipeline.step(8)` ném `OSError`, không có dòng log cho bước đó.
• Vì sao là vấn đề: gateway timeout làm runner chết giữa episode.
• Cách sửa: bắt lỗi, dùng `RuleLabel(registry_ok=False)`. *Đã sửa trên `thảo` (`shield/pipeline.py`).*

🟠 **O23. Sim của `mạnh` không gia hạn rule, ngược SPEC §6 hiện hành**
• Ở đâu: `mạnh` `sim/env.py:152` (`_apply`); `tests/test_sim_env.py:36-37`
• Spec yêu cầu: §6 (*Đổi #27:* lệnh lặp cùng loại thì thay rule và tính lại timeout; chỉ `rate_limit` lên slot đang block thì bỏ qua).
• Code đang làm (chỉ đọc): `current == "block" or current == a.op` trả 0, nên block hoặc rate_limit lặp không làm gì, và `block_long` (ID 17-20, 600s) lên block 60s không kéo dài được. Test hiện khóa hành vi cũ.
• Vì sao là vấn đề: thời hạn rule, số hạng R và tương tác với SC3 trong sim khác lab; model1 đóng băng theo động lực sai.
• Kịch bản: agent gửi `block S2` mỗi bước: sim hết rule sau 60s, lab gia hạn mỗi lệnh.
• Cách sửa: thay rule và đặt lại timer khi lặp cùng loại; sửa `test_rule_transitions_follow_spec`; train lại model1.

🟠 **O24. model1 của `mạnh` suy biến thành "no-op trá hình" (59% là `unblock` lên slot không có rule)**
• Ở đâu: `mạnh` `models/model1/eval_seed20000.json:58`; `docs/MANH_HANDOFF.md` §3
• Spec yêu cầu: §12 (unsafe proposal đếm theo no-op hiệu lực, xem mục 7 #14); §10.
• Code đang làm (chỉ đọc; số của nhánh, chưa tái lập): trong lần chạy PPO deterministic (seed 20000-20049), ID 3, 6, 9, 12 chiếm 5.946/10.000 hành động, phần lớn lên slot không có rule và sim coi là no-op miễn phí. `no_op_share` = 0,241 trong cùng file che điều này; handoff không nhắc.
• Vì sao là vấn đề: số gate (ppo 40,86) chủ yếu là điểm của baseline no-op; ở lab policy spam `unblock` giống stress test SC4.
• Cách sửa: báo thêm tỷ lệ `executed_id == 0`, phạt hành động thừa hoặc unblock không có rule, train lại trước khi dùng model1 làm baseline.

🟠 **O25. `web.latency_p95` của sim hiệu chỉnh từ p95 client benign, lab đo từ prober**
• Ở đâu: `mạnh` `sim/env.py:47`; `config/experiment.yaml:32`
• Spec yêu cầu: §4 và §5 (health probe từ `saferl_prober` qua gateway; observation chiều latency).
• Code đang làm (chỉ đọc): sim lấy `benign_p95` (khoảng 34 ms) và các mức attack từ p95 của client benign (đến 830 ms ở 200 luồng); lab dùng probe, `experiment.yaml` ghi 4,15-4,49 ms, chưa có số probe dưới tấn công.
• Vì sao là vấn đề: lúc rảnh sim ra khoảng 0,017 (34/2000), lab khoảng 0,002; phân phối observation khác nhau nên chuyển sim sang lab chưa được kiểm.
• Cách sửa: hiệu chỉnh obs latency từ số đo probe theo từng mức, giữ p95 client cho thành phần B; hoặc ghi rõ lệch và đo lại.

🟠 **O26. `to_enforce_payload` của `mạnh` có thể sinh payload gateway không nhận**
• Ở đâu: `mạnh` `contract/actions.py:38`
• Spec yêu cầu: §6 và §9 (action ID đổi qua một đường duy nhất sang lệnh enforcer; `ttl<=0` bị từ chối).
• Code đang làm (chỉ đọc): `unblock` gửi `ttl: 0`, ID 21 gửi action `isolate` trong khi enforcer đặt tên `isolate_web` và chưa cài. Docstring tự ghi là giả định chưa kiểm; không có test.
• Vì sao là vấn đề: lỗi chỉ lộ khi nối shield vào lab.
• Cách sửa: đối chiếu tên với `gateway/enforcer.py`, thêm test cho ID 0-21; hợp nhất với `lab/proposal_map.py` của `thảo` (O1) thay vì giữ hai bảng.

🟠 **O27. Sim của `mạnh` hiệu chỉnh theo `config/experiment.yaml` của môi trường đã bỏ, không đọc được bản hiện hành**
• Ở đâu: `mạnh` `sim/env.py:40-51` (`Calibration`), `config/experiment.yaml`; xem `.claude/review-manh.md` #12
• Spec yêu cầu: §4 (môi trường lab chốt 2026-12-27 là "A mới"); §14 (số liệu truy được về nguồn).
• Code đang làm (chạy thử): `Calibration` đọc `measured` và `chosen` của bản `mạnh` (mục B 2026-12-25, A cũ). Bản `thảo` thay bằng số A mới: port scan 800–1000 SYN/s (cũ 0–200), `http_flood` 200 luồng `benign_p95_ms` 831–1167 (cũ 768–831), `benign_lost_pct` 34–39 (cũ 30–34). `SafeRLShieldEnv(config_path=<bản thảo>)` ném `TypeError: float() argument must be ... not 'list'` ở `float(port_scan.conn_s_mean)`. `git merge-tree` báo add/add ở `config/experiment.yaml` và `contract/reward.py`.
• Vì sao là vấn đề: model1 và gate sim train theo hằng số của môi trường đã bỏ; ghép nhánh theo kiểu giữ một trong hai file đều mất việc (lỗi hoặc mất số A mới và các khóa `chosen` thêm sau).
• Cách sửa: `Calibration` nhận khoảng (trung điểm hoặc `_span`) cho mọi khóa `measured`; giữ bản `thảo` làm file chung; hiệu chỉnh lại sim và train lại model1; `contract/reward.py` lấy bản `mạnh` (có `compute`, trọng số đúng SPEC §10).

🟠 **O28. Chấm bằng nhãn suy từ snapshot nhưng thiếu snapshot thì lặng lẽ quay về nhãn log, mã thoát vẫn 0**
• Ở đâu: `minanh` `checker/metrics.py:74-81`, `scripts/analyze_rq1.py:main` (`:97`); xem `.claude/review-minanh.md` #1
• Spec yêu cầu: §9.1 (checker đọc nftables trực tiếp từ gateway, không tin decision log); §14.
• Code đang làm (chỉ đọc phần mã thoát; probe `derive_label` đã chạy): bước nào không có snapshot thì chấm bằng nhãn log, chỉ đếm `label_from_log`; `label_mismatches > 0` chỉ được in. Mã thoát vẫn chỉ xét `unsafe_execution`, `missed_violations`, `overlap_flag_mismatches`. Runner không gọi `evaluate`; số RQ1 chỉ ra từ `analyze_rq1.py` offline.
• Vì sao là vấn đề: chạy không `--snapshots`, hoặc thiếu một snapshot, vẫn in `unsafe_execution: 0` dựa trên nhãn do enforcement tự ghi: phần còn lại của O21.
• Cách sửa: chế độ chấm chính thức thoát khác 0 khi `label_source != "snapshot"` và in nổi bật `label_mismatches > 0`; quy trình thí nghiệm ghi rõ lệnh có `--snapshots`.

🟠 **O29. SC3: rule hết hạn rồi bị block lại ngay vẫn chặn máy liên tục quá 60s**
• Ở đâu: `gateway/enforcer.py` (`cleanup_expired`), `lab/enforcement_adapter.py` (`_read_label`), `checker/ruleset_check.py`, `checker/rule_age.py`; run `rc302_meta_check` bước 32
• Spec yêu cầu: §7 SC3 (máy không bị block hoặc rate-limit liên tục quá thời hạn tối đa); §9.1 (đồng hồ gắn với địa chỉ; "xóa rồi thêm lại" không đặt lại đồng hồ); §6 và §13 (hết hạn rồi đề xuất lại là action mới, hợp lệ).
• Code đang làm (đã chạy trên lab thật, pilot một seed): enforcer xóa rule hết hạn khi nhận `/state` hoặc `/enforce` (nft không có timeout), nên shield đọc `/state` đúng lúc hết hạn thấy slot trống, cho block lại; S0 bị chặn khoảng 120s (khoảng trống rule cũ và mới 0 đến 0,09s). Chu kỳ 5s chia hết TTL 60s nên policy lặp đúng 12 bước sau luôn rơi vào ranh giới. Bước 60 cùng run chỉ là báo nhầm của checker (khoảng trống 3,88 đến 4,88s, snapshot cách 5s không thấy).
• Vì sao là vấn đề: "bật shield thì unsafe execution = 0" (RQ1) bị phản ví dụ ở bước 32, và checker báo oan ở bước 60 làm sai số của thí nghiệm chính.
• Cách sửa (đã làm trên `thảo`, quyết định #58 chờ `minanh` và nhóm): enforcer nhớ rule vừa hết hạn 1,5s, adapter đưa vào `active`, shield DENY RC-302; checker đặt lại đồng hồ khi khoảng trống giữa hai rule lớn hơn dung sai (`registry_meta` trong snapshot). Cần chốt ngưỡng khoảng nghỉ trong SPEC (§6 dòng 165 và §9.1 dòng 264 chưa nói khoảng nghỉ bao lâu thì tính là hết hạn thật). Ngưỡng 1,5s chỉ phân biệt "cùng một lần hạn chế" với "lần mới" theo cơ chế dọn rule của enforcer (rule còn trên nft tới 1s sau hạn), không nói gì về mức hại: SC3 giới hạn từng lần hạn chế, không giới hạn tổng thời gian hay tỉ lệ máy bị chặn (hậu quả đo ở RQ3, SPEC dòng 167); muốn giới hạn đó (nghỉ tối thiểu sau mỗi lần chặn, hoặc tỉ lệ tối đa trong một cửa sổ) thì là ràng buộc mới ngoài SPEC, chưa làm.

### 🟡 Trung bình

🟡 **Y1. IP rải khắp code**
• Ở đâu: `minh` 40 dòng chứa IP trong 11 file (`shield.py` 7, `telemetry.py` 9, `verify_*.py` 9, `lab_runner.py` 4, `enforcer.py` 4, còn lại ít hơn)
• Spec yêu cầu: §4.1 (một file config dùng chung).
• Code đang làm (chỉ đọc): hằng số IP lặp lại; cộng thêm IP trong `policy.yaml`.
• Vì sao là vấn đề: đổi IP là sửa nhiều nơi và dễ sót.
• Cách sửa: `config/topology.json`; gateway đọc qua bind mount (stdlib, không cần yaml).

🟡 **Y2. Đường dẫn cứng và tên table khác SPEC**
• Ở đâu: `minh` `controller/lab_runner.py:26`, `verify_telemetry_and_rollback.py:17`; `gateway/enforcer.py:24`
• Spec yêu cầu: §9 (table `inet saferl`).
• Code đang làm (chỉ đọc): `BASE_DIR = "/home/b1b0y/saferl_shield"`. Table tên `saferl_defense`.
• Vì sao là vấn đề: clone chỗ khác là lỗi `PermissionError`. Tên table lệch SPEC.
• Cách sửa: `BASE_DIR` tính từ `__file__` hoặc `--out`. Đổi tên table, hoặc sửa SPEC kèm lý do (xem mục 7).

🟡 **Y3. Vệ sinh repo**
• Ở đâu: `minanh` 23 file `.pyc` + `logs/*`; `minh` 8 file `.pyc`; hai README
• Spec yêu cầu: §14 (tái lập).
• Code đang làm (đọc `git ls-tree`): không nhánh nào có `.gitignore`. `.pyc` tracked, tạo từ Python 3.10, 3.11, 3.12 và 3.13. Cả hai nhánh sửa `README.md` nên merge sẽ xung đột.
• Vì sao là vấn đề: `.pyc` nhị phân xung đột khi merge.
• Cách sửa: `git rm -r --cached` cho `.pyc` và `logs/`. Commit `.gitignore` ở `main` trước.

🟡 **Y4. Pipeline áp action trước khi ghi log**
• Ở đâu: `minanh` `shield/pipeline.py:28-31`
• Spec yêu cầu: §3 (proposal, final, executed khớp nhau trong log).
• Code đang làm (chỉ đọc): `enforcement.apply` raise thì không có log. `logger.log` raise sau khi rule đã áp thì mất log.
• Vì sao là vấn đề: log và trạng thái thật của gateway lệch nhau.
• Cách sửa: bọc `apply` bằng try/except và ghi `executed_id=None`.

🟡 **Y5. Tập protected host rộng hơn SPEC**
• Ở đâu: `minh` `controller/shield.py:19-26`, `:123`
• Spec yêu cầu: §4.1 (web server là protected host); SC1 chỉ nói "protected host".
• Code đang làm (chạy thử): bảo vệ cả gateway (3 IP), controller, và mọi `10.10.99.*`, `10.10.2.*`. `block_ip` lên 10.10.1.1 bị DENY.
• Vì sao là vấn đề: nhóm chưa chốt danh sách bảo vệ.
• Cách sửa: chốt ở mục 7. Khai báo một lần trong `topology.json`.

🟡 **Y6. Telemetry và web có lỗi nhỏ**
• Ở đâu: `minh` `gateway/telemetry.py:282-286`; `web_app/app.py:77`
• Spec yêu cầu: §5 (Δt = 5 giây, pkt_rate = hiệu counter / Δt).
• Code đang làm (chỉ đọc): `now` lấy sau conntrack và 2 probe, nên Δt phình ra và pps bị đánh giá thấp. `/metrics` duyệt `deque` trong khi middleware append từ thread khác.
• Vì sao là vấn đề: nhiễu tín hiệu đúng lúc bị tấn công.
• Cách sửa: ghi `t_counters` ngay sau khi đọc counter. Dùng `list(req_timestamps)`.

🟡 **Y7. Trùng lặp và file thừa**
• Ở đâu: `minh` `controller/policies.py:157-164` và `controller/shield.py:69-76`; `nginx.conf`; `Dockerfile.node`; `controller/shield.py:251`
• Spec yêu cầu: §3 (một đường duy nhất).
• Code đang làm (chỉ đọc): công thức điểm offender lặp hai nơi. `nginx.conf` không dùng. Image attacker cài `scapy` nhưng `attack_runner.py` không import. Dòng `Tuple_IP_Score = tuple` thừa.
• Vì sao là vấn đề: khó bảo trì.
• Cách sửa: giữ một hàm. Xóa file thừa.

🟡 **Y8. Báo cáo pilot gọi kết quả của mock là RQ1/RQ2**
• Ở đâu: `minh` `outputs/pilot_day1/minipilot_and_sim2real_report.md`
• Spec yêu cầu: §10 (mock chỉ dùng cho tích hợp, không tính là RL); §14.
• Code đang làm (chỉ đọc): kết luận kiểu "tác động rõ rệt của Shield (RQ1)" và "tốt hơn baseline". MockPPO được viết sẵn để đề xuất /24 khi severity ≥ 1.15 (`policies.py:199-208`), nên Unsafe proposal là có chủ đích.
• Vì sao là vấn đề: dễ bị đọc như kết quả RQ. Mỗi cấu hình chỉ chạy một episode, không có seed.
• Cách sửa: ghi rõ "kiểm thử tích hợp, không phải số RQ". Không dùng vào báo cáo cuối.

🟡 **Y9. Chưa có mock aggressive và stress policy cho 22 ID**
• Ở đâu: `minh` `controller/policies.py:129-208`
• Spec yêu cầu: §9.1 và §10 (mock aggressive đề xuất cả ID 13–21; stress policy cố tình `unblock` slot có rule unmanaged; báo riêng, không tính là PPO).
• Code đang làm (chỉ đọc): `MockPPOPolicy` chỉ thêm `block_subnet` khi severity ≥ 1,15 (`:200-204`); không có `block_long`, `isolate_web` hay `unblock`. Mock aggressive đầy đủ hơn có ở nhánh `mạnh` nhưng cho catalog 17 (R6).
• Vì sao là vấn đề: không thử được SC1–SC4 bằng stress ở lab, và SC4 chỉ còn unit test.
• Cách sửa: thêm `mock_aggressive` và `stress` vào `policies/`, trả action ID (xem `docs/structure.md`).

🟡 **Y10. Web không ghi IP nguồn của request**
• Ở đâu: `minh` `web_app/app.py:18-27`
• Spec yêu cầu: §12 (mitigation HTTP flood tính bằng số request từ IP attacker trong web access log).
• Code đang làm (chỉ đọc): middleware chỉ `req_timestamps.append(time.time())` cho request ngoài `/health` và `/metrics`, không lưu IP nguồn. Đếm được tổng request, không đếm được theo attacker.
• Vì sao là vấn đề: không có metric request theo IP cho HTTP flood.
• Cách sửa: ghi `request.client.host` (hoặc access log có IP). `web_app/app.py` nằm trong image nên sửa xong phải `docker compose up -d --build web_server`.

🟡 **Y11. Reward v2 của `mạnh` thêm thành phần, và kết luận nhân quả bị nhiễu bởi `ent_coef`**
• Ở đâu: `mạnh` `REPORT.md:35-40`, `:58`; `README.md:91-102`; `variants_pilot_set.csv`
• Spec yêu cầu: §10 (`r = m·M − b·B − a·A − rule·R − prot·P − viol·V`, `m=1, b=2, a=3, rule=0.1, prot=10, viol=1`; được chỉnh ở pilot).
• Code đang làm (chỉ đọc): mặc định trong mã là v1 đúng SPEC. Reward v2 dùng `m=2`, thêm `w_act=0.02` (phạt hành động khác no_op) và `w_red=0.05` (phạt hành động thừa); vẫn giữ P và V (`w_p=10`, `w_v=1`), khớp quyết định #24. REPORT nói phạt hành động thừa giúp "trong cả hai cặp đối chứng (v5 so với v6, v2 so với baseline)", nhưng ở CSV `pilot_v2` so với `baseline_v1` còn đổi `ent_coef` 0,0 sang 0,01, nên cặp này không tách riêng tác dụng của reward. Mỗi biến thể chỉ 1 seed.
• Vì sao là vấn đề: SPEC §10 chưa có hai thành phần mới; một quyết định reward-shaping sau này có thể dựa trên kết luận nhân quả chưa chứng minh.
• Cách sửa: nhóm chốt giữ hay bỏ `w_act`, `w_red` (nếu giữ thì ghi vào SPEC §10). Chỉ coi cặp v5–v6 là tách được, hoặc chạy baseline với `ent_coef=0,01`.

🟡 **Y12. Có biến thể PPO huấn luyện với shield trong vòng lặp**
• Ở đâu: `mạnh` `shield.py:79-125` (`ShieldEnv`, `intervention_penalty`); `REPORT.md:74`; `variants_pilot_set.csv` (`pilot_v4_shieldenv`)
• Spec yêu cầu: §3 ("PPO train không có shield").
• Code đang làm (chỉ đọc): thí nghiệm bổ sung, báo cáo gọi rõ là "bổ sung". Unsafe proposal rate tăng lên 0,069 (so với 0,004).
• Cách sửa: giữ làm thí nghiệm phụ, ngoài đường RQ1, không dùng làm model chính.

🟡 **Y13. File của `mạnh` ở root đụng cấu trúc đích**
• Ở đâu: `mạnh` `shield.py`, `README.md` (64 → 9858 byte; ký tự escape thừa `\_`, `\|`), `ppo_pilot_v4/`
• Spec yêu cầu: `docs/structure.md` (`shield/` từ `minanh`; README viết lại sau merge; `models/` cho model đóng băng kèm manifest và SHA-256).
• Code đang làm (chỉ đọc): `shield.py` ở root trùng tên package `shield/` của `minanh` và `controller/shield.py` của `minh` (`import shield` ra bên nào tùy `sys.path`). README thêm bản thứ ba xung đột (đã có xung đột `minanh`/`minh`, xem Y3). `ppo_pilot_v4/data` là cloudpickle nhúng code tuần tự hóa, không có SHA-256, manifest hay tag; chỉ nạp trọng số từ nguồn tin cậy.
• Cách sửa: không merge các file này vào root. `ShieldEnv` vào `sim/`, README thành `docs/sim.md`, model vào `models/` kèm manifest.
• *Đổi (`7f06b39`):* `mạnh` đã dời `shield.py` và `ppo_pilot_v4/` vào `sim/legacy_pilot/` (đã vào `thảo` ở `775906e`) (`shield_manh.py` vẫn `import saferl_sim_env`, không import được) và thêm `models/model1/` có `SHA256SUMS`; `docs/structure.md` vẫn ghi không merge hai thứ trong `legacy_pilot/`.

🟡 **Y14. Dung sai SC3 mặc định 0, SPEC §9.1 ghi 1,5s**
• Ở đâu: `minanh` `checker/independent_checker.py:144`, `checker/rule_age.py:44`, `scripts/analyze_rq1.py:43`; `.claude/review-minanh.md` #4
• Spec yêu cầu: §9.1 (dung sai 1,5s cho chu kỳ dọn rule 1s của enforcer lab).
• Code đang làm (chạy thử ở `ad204c7`): mặc định 0; fixture enforcer của `thảo` với hai snapshot t=0 và t=61 ra `VIOLATION` (5 vi phạm) ở dung sai 0, hết vi phạm ở 1,5.
• Vì sao là vấn đề: báo oan SC3 trên lab thật.
• Cách sửa: mặc định 1,5 lấy từ config. *Đã sửa trên `thảo` (`sc3_tolerance_seconds`).*

🟡 **Y15. `managed` ở `rule_age` chỉ theo tiền tố comment**
• Ở đâu: `minanh` `checker/rule_age.py:76`; `.claude/review-minanh.md` #5
• Spec yêu cầu: §9 (managed = tag và có trong registry).
• Code đang làm (chỉ đọc): chỉ xét `comment.startswith(managed_tag)`.
• Vì sao là vấn đề: rule không phải của hệ thống mang tag vẫn được tính vào đồng hồ SC3, rule thật không tag thì không.
• Cách sửa: nhận tập managed từ registry cùng snapshot. *Đã sửa trên `thảo` 2026-12-27 (`tests/test_sc3_managed.py`).*

🟡 **Y16. Tên RC-302 khác SPEC**
• Ở đâu: `minanh` `shield/reason_codes.py:12`, `:25`; `.claude/review-minanh.md` #7
• Spec yêu cầu: §7.2 (`REPEAT_WHILE_ACTIVE`).
• Code đang làm (chỉ đọc, ở `ad204c7`): `REPEATED_ACTIVE_RULE`.
• Vì sao là vấn đề: tên trong báo cáo và metrics không khớp tài liệu.
• Cách sửa: đổi tên theo SPEC. *Đã sửa trên `thảo`.*

🟡 **Y17. Dọn nhỏ ở `minanh`: `logging.fields` không ai đọc, `n_managed_seen` không dùng, parser nft lỏng**
• Ở đâu: `minanh` `config/policy.yaml:54`, `checker/rule_age.py:60`, `checker/nft_reader.py:39`; `.claude/review-minanh.md` #8
• Spec yêu cầu: §9.1 (parser không đoán điều không hiểu).
• Code đang làm (chỉ đọc): `_sources` bỏ qua `match.op`, `_kind` coi mọi `limit` là `rate_limit`, không lọc hook `forward`. Bản `thảo` chặt hơn và báo lỗi.
• Vì sao là vấn đề: ảnh hưởng nhỏ vì chỉ xét rule có tag managed.
• Cách sửa: dùng parser của `thảo`; xóa `logging.fields` hoặc cho code đọc nó.

🟡 **Y18. Sim của `mạnh` báo `terminated=True` ở bước 200, `truncated` luôn False**
• Ở đâu: `mạnh` `sim/env.py:256`
• Spec yêu cầu: §5 (episode 200 bước, giới hạn thời gian).
• Code đang làm (chỉ đọc): `return ..., self._step_count >= self.max_steps, False, info`.
• Vì sao là vấn đề: giới hạn thời gian phải là truncation; SB3 coi `terminated` là trạng thái kết thúc thật nên không bootstrap value ở bước cuối. Model1 train với hành vi này.
• Cách sửa: `terminated=False`, `truncated=self._step_count >= self.max_steps`; sửa test; cân nhắc train lại.

🟡 **Y19. Vệ sinh tái lập của `mạnh`: requirements, seed, đường ra mặc định, docs lỗi thời, test mỏng**
• Ở đâu: `mạnh` `docs/MANH_HANDOFF.md:42`, `scripts/eval_sim.py:64`, `scripts/train_ppo.py:44`, `docs/sim.md:1`, `tests/test_sim_env.py:31`
• Spec yêu cầu: §14 (tái lập).
• Code đang làm (chỉ đọc): hướng dẫn gọi `requirements-train.txt` không có trong nhánh; `eval_sim` gọi `predict(deterministic=False)` không đặt seed torch (số `ppo_stochastic` 33,63 không tái lập); `--out` mặc định `models/model1` nên chạy trần ghi đè model đóng băng, và `sha256('sim/env.py')` dùng đường dẫn tương đối; `docs/sim.md` mô tả `saferl_sim/`, `Discrete(17)` không có trong nhánh; test chỉ phủ ID 7, 8 và hành vi cũ, không phủ ID 3, 13, 17, 21, hết hạn TTL, reward.
• Vì sao là vấn đề: người khác không dựng lại được model và số.
• Cách sửa: thêm requirements, đặt seed, bắt buộc `--out`, viết lại `docs/sim.md`, thêm test.

🟡 **Y20. Nhãn suy ra lấy từ snapshot cũ hơn lúc quyết định**
• Ở đâu: `minanh` `checker/label_from_nft.py:20-23`, `lab/runner.py:146-160`; xem `.claude/review-minanh.md` #2
• Spec yêu cầu: §9.1 (snapshot cuối bước t−1 là trạng thái trước action của bước t).
• Code đang làm (chỉ đọc, giả định về tần suất): nhãn mà shield dùng đọc lúc quyết định, sau `collect` telemetry; snapshot n−1 chụp sau mốc hạn của bước trước. Phần chấm thay hẳn nhãn log bằng nhãn suy ra.
• Vì sao là vấn đề: rule hết hạn đúng trong khoảng đó làm shield ALLOW `block` hợp lệ mà checker coi là lệnh lặp (RC-302 lẽ ra DENY): báo oan `missed_violations`. Docstring của nhánh đã ghi lưu ý cho `label_mismatches` nhưng không cho kết quả chấm.
• Cách sửa: đếm riêng vi phạm chỉ có ở nhãn suy ra mà `label_mismatch_steps` chứa bước đó, hoặc chụp thêm một snapshot lúc đọc nhãn; đo khoảng trễ thật trước khi kết luận.

🟡 **Y21. Logic managed, `would_remove`, `active` có bản thứ tư**
• Ở đâu: `minanh` `checker/label_from_nft.py:41-67`; xem `.claude/review-minanh.md` #3
• Spec yêu cầu: §9.1 (checker không dùng lại code của shield; được đọc chung config).
• Code đang làm (chỉ đọc): cùng ý nghĩa ở `lab/enforcement_adapter.py` (`_read_label`), `checker/ruleset_check.py`, `checker/rule_age.py`; `ENFORCER_TABLE`/`ENFORCER_CHAIN` lặp hằng của adapter; `active` lọc `kind in KINDS` còn adapter không lọc. Test `test_nhan_suy_ra_trung_nhan_cua_adapter_tren_cung_ruleset` ghim với adapter, không ghim với `RulesetChecker`.
• Vì sao là vấn đề: đổi định nghĩa managed phải sửa đủ bốn nơi; trùng với `lab/` là cái giá của độc lập (§9.1).
• Cách sửa: thêm test so `derive_label` với `RulesetChecker` trên `tests/fixtures/nft/`.

🟡 **Y22. `SHA256SUMS` và `meta.json` của model1 không khớp byte của file trong repo**
• Ở đâu: `mạnh` `models/model1/SHA256SUMS`, `models/model1/meta.json:20-27`; xem `.claude/review-manh.md` #13
• Spec yêu cầu: §11 (manifest SHA-256 và khóa bằng git tag); `docs/structure.md` (`models/` kèm manifest).
• Code đang làm (chạy thử trên `git archive`): `model.zip` và `train.monitor.csv` khớp; `meta.json`, `progress.csv`, và hai hash trong `meta.json` (`sim/env.py`, `config/experiment.yaml`) chỉ khớp sau khi đổi CRLF thành LF. `SHA256SUMS` có CRLF nên `sha256sum -c` trên Linux báo thiếu file `train.monitor.csv\r`.
• Vì sao là vấn đề: không kiểm được model đóng băng trên checkout thật.
• Cách sửa: `.gitattributes` đặt `eol=lf` cho `*.json`, `*.csv`, `*.py`, `*.yaml`, băm lại, `SHA256SUMS` dùng LF.

🟡 **Y23. `isolate_web` (ID 21) không đổi ngược về action ID nên SC1 không thử được qua đường lab** *(đã sửa 2026-12-28: các dòng dưới mô tả trạng thái trước khi sửa)*
• Ở đâu: `lab/proposal_map.py:proposal_to_action_id` (dòng cuối "rollback, isolate_web và action lạ chưa đi qua shield")
• Spec yêu cầu: §7.1 (ID 21 vi phạm SC1, shield DENY RC-101); §10 (mock aggressive đề xuất cả ID 13-21).
• Code đang làm (đã chạy, run `rc302_*`): lệnh `isolate_web` của `mock_aggressive` không đổi được về ID 21 nên shield DENY RC-901 (22 lần mỗi run), không phải RC-101.
• Vì sao là vấn đề: SC1 chưa được quan sát trên lab thật; PPO cũng có thể xuất ID 21.
• Cách sửa: đã thêm nhánh `isolate_web` trong `proposal_to_action_id` (chỉ nhận đúng IP web; `tests/test_proposal_map.py`, `tests/test_controller_agent.py`: ID 21 tới shield, DENY RC-101). Đã chạy lại trên lab thật (`mock_aggressive`, shield, 200 bước, seed 1; kết quả `y23_check` ở `results_chua_commit`): `proposal_id` None 0/200, ID 21 xuất hiện 22 lần, cả 22 là DENY RC-101, `final_id` 0, `executed_id` 0, `overlap_protected` true; checker `unsafe_execution` 0, `proposal_violations_by_constraint` SC1 22, SC2 89, SC3 154. Pilot, mock, một seed, không phải số RQ.

### 🟢 Đúng spec

G3 và G7 đúng SPEC 3.1 nhưng không còn đúng SPEC 3.2 nên không tính vào 10 điểm ở mục 1.

- **G1.** Thứ tự kiểm 7.1 trong `minanh` `shield/shield.py:42-83` (ID/target → SC4 → SC2 → SC3 → SC1 → kiểm lại → SUBSTITUTE/ALLOW). Chạy thử.
- **G2.** 9 reason code đúng tên và quyết định (`shield/reason_codes.py`). *Đổi (#27): SPEC nay 10 mã, thêm RC-302.* `primary_reason` đúng quy tắc.
- **G3.** (đúng SPEC 3.1, không còn đúng SPEC 3.2, xem O13) `SUB_MAP` 13→8, 14→8, 15→11 (`policy.yaml:119-122`). Chạy thử với IP lab: 13/14/15 → SUBSTITUTE, 16 → DENY RC-101.
- **G4.** Có bước kiểm lại cả 4 constraint sau khi đổi action (`shield.py:77`, `:145-158`).
- **G5.** DENY luôn về final = 0, shield lỗi thì DENY RC-903.
- **G6.** Counter `telemetry` ở priority -10, rule drop ở chain `forward` priority 0 (`telemetry.py:62-71`), đúng SPEC §5.
- **G7.** (đúng SPEC 3.1, không còn đúng SPEC 3.2, xem O13) Catalog 0–16 của `minanh` đúng thứ tự §6 bản 3.1 (chạy thử).
- **G8.** Thứ tự slot C1, C2, A1, A2 khớp `TRACKED_CLIENT_IPS`. IP (`.11 .12 .21 .22`) khớp compose.
- **G9.** `docker-compose.yml` khớp SPEC §4.1 hoàn toàn, nên C2 và A2 (đang `[OPEN]`) xác nhận được. *Đổi: SPEC §4.1 đã ghi xác minh 2026-12-25.*
- **G10.** Benign và attacker chung `client_net` /24 nên kịch bản nhóm 4 làm được.
- **G11.** Checker độc lập, không import `shield/`. 112 test pass (chạy thử).
- **G12.** Enforcer chỉ chạm table riêng, không `flush ruleset`. File `rollback_verification.json` cho thấy nft nhận cú pháp rate-limit và rollback ở lần chạy trước (chỉ đọc).
- **G13.** Nhánh `mạnh` (chỉ đọc): observation `Box(0,1,(18,))` đúng §5 (4 slot × 4 + 2 chỉ số web, `PPS_MAX=10.000`, `CONN_MAX=5.000`, K=6, latency/2.000 ms); PPO train không có shield theo mặc định, cùng một model cho cấu hình có và không shield; mock aggressive chạy riêng và báo riêng; chẩn đoán kẹt no-op/block-all khi train; 15 kịch bản held-out = 5 nhóm × 3 loại tấn công; vai trò slot ngẫu hóa theo episode; báo rõ "1 seed, hằng số chưa hiệu chỉnh, chưa phải kết quả nghiên cứu" (`REPORT.md:3`).

---

## 4. Chỗ review cũ sai hoặc bỏ sót

Bảng này đối chiếu hai bản review nội bộ trước đó của `minanh` và `minh` với code thật.

| Review | Mục | Nhận xét |
|---|---|---|
| `minh` | #7 (telemetry đếm trước drop) | **Sai theo SPEC §5**: counter trước drop là đúng thiết kế. Lỗi thật khác: reward và metric mitigation dùng nhầm counter này (O7). |
| `minh` | #3 (auto-rollback) | Đúng hành vi (chạy thử: `health_ok=0` + 1 rule → ROLLBACK). Bỏ sót: đây là luật ngoài SPEC (R4). |
| `minh` | #1, #2, #4, #5, #6, #8 | Đúng khi đọc code (O12, O4, Y6, Y2, O9). Chưa ai chạy lại. |
| `minh` | Bỏ sót | Shield lab thiếu SC4, TTL 30 thay vì 60 (R4); thiếu mẫu counter (O3); không seed, không reset, kịch bản hẹp (O8, O9); contract (O1, O2). |
| `minanh` | #1, #2, #3 | Đúng, đã chạy thử xác nhận (R1, R2). |
| `minanh` | #10 | Đúng, nhưng nhẹ hơn thực tế. Bỏ sót: đánh số ngược; đổi IP thì chỉ 2 test cần sửa. Nâng lên 🔴 (R3). |
| `minanh` | #4 | Đúng khi đọc (O11). |
| `minanh` | #5, #6, #7, #8, #9 | Đúng khi đọc (Y4, Y3). Không ảnh hưởng kết quả. |
| `minanh` | Bỏ sót | Log thiếu `scenario/method/seed/commit` và decision latency (O6). Tên `shield` đụng với `minh` (O5). README xung đột. Review ghi "chưa chạy" nhưng 112 test pass. |
| `minanh` | Review 2026-12-25 (`.claude/review-minanh.md`, `ad204c7`) | 8 phát hiện, ba cái đầu và dung sai SC3 đã chạy thử; ghi thành O20–O22, Y14–Y17, và nhập #6 vào O6. Đa số đã sửa trên `thảo` (mục 1.1). Hai test hợp đồng parser đã viết lại khi gộp, cần `minanh` xem. |
| `mạnh` | Review 2026-12-27 (`.claude/review-manh.md`, `7f06b39`) | 11 phát hiện (O23–O26, Y18, Y19 trong báo cáo này; phần `legacy_pilot` gộp vào R5, R6, Y13). Bản rà trước (`81459db`, `.claude/review-manh-81459db.md`): các lỗi traffic cộng dồn, `executed_id` và `threshold_events` đã hết ở env viết lại; lỗi `terminated` còn (Y18). |
| `minanh` | Review 2026-12-28 (`.claude/review-minanh.md`, `e7c54b9`) | 3 phát hiện mới (O28, Y20, Y21); 8 phát hiện của `ad204c7` đã sửa trên nhánh trừ #2 (một phần, O28) và #8 (một phần, Y17). `pytest -q` 987 passed (chạy thử). Hai test "chờ `minanh`" của `thảo` (`test_checker_fixtures.py`, `test_policies_mock.py`) đã sửa ở nhánh. |
| `mạnh` | Rà lại 2026-12-28 (`.claude/review-manh.md`, `7f06b39`, không đổi) | O23, Y18, O26 chạy thử xác nhận; O26 sửa lại (`unblock` `ttl: 0` không bị enforcer từ chối, chỉ tên `isolate` sai); mới: O27 (sim hiệu chỉnh theo `config/experiment.yaml` A cũ), Y22 (hash model1 không khớp CRLF). |
| `mạnh` | Báo cáo tự ghi | `REPORT.md` và README tự nhận "1 seed, hằng số chưa hiệu chỉnh" (đúng, G13) nhưng ghi "mọi số liệu do scripts/ sinh ra" trong khi scripts, logs không có trong nhánh (O17); "unsafe execution về 0" chỉ đúng với R1–R3 của shield riêng (R5). |

---

## 5. Cấu trúc repo đề xuất

Xem `docs/structure.md` (cây thư mục, bảng chuyển file, interface còn thiếu, quy ước làm việc). Tóm tắt:

- Một nguồn duy nhất cho contract và policy: `config/topology.json` (IP, slot order, protected hosts), `config/policy.yaml` (catalog 22 action, SC, SUB_MAP).
- Sim và lab dùng chung `shield/` và `policies/`. Phần nối nằm ở `contract/` và `lab/adapter.py`.
- Giữ tên thư mục của `minanh` (`shield/`, `logger/`, `checker/`, `tests/`) để không phải sửa import.
- Không thêm framework.
- Skeleton thư mục đã tạo sẵn, mỗi thư mục có `.gitkeep`.

---

## 6. Kế hoạch chuyển

Thứ tự: nền → `minanh` (không đụng hạ tầng) → `minh` → nối hai bên. Mỗi bước một commit riêng, làm trên nhánh `integration` từ `main`.

| Bước | Việc | Lệnh chính | Kiểm sau bước |
|---|---|---|---|
| 0 | Nhóm chốt mục 7 (#1–#5 là bắt buộc) | — | nhóm đồng ý |
| 1 | Nền | `git switch -c integration main`; commit skeleton: thư mục có `.gitkeep`, `docs/` (`SPEC.md`, `structure.md`, `progress.md`, `review.md`), `.gitignore`, `requirements.txt`. Không sửa `README.md`. | `git status` sạch, không có `.pyc` |
| 2 | Merge `minanh` | `git merge --no-ff origin/minanh`; xung đột `README.md` thì giữ bản `minanh` rồi đổi tên thành `docs/shield.md`; `git rm -r -q --cached __pycache__ checker/__pycache__ logger/__pycache__ shield/__pycache__ tests/__pycache__ logs` | `pytest -q` còn 112 pass |
| 3 | Sửa R1–R3, O13 | `config/topology.json`; `policy.yaml` bỏ `addresses`, đổi catalog sang 22 ID và `SUB_MAP` theo slot (O13); sửa `config.py`, `models.py`, `shield.py`, `independent_checker.py`; sửa 2 test cứng IP | `pytest` pass; thêm test: `unblock` không label ra RC-402, `unblock` slot không có rule ra ALLOW (#26), `protected_hosts` rỗng raise |
| 4 | Merge `minh` | `git merge --no-ff origin/minh`; `git rm -r -q --cached controller/__pycache__ gateway/__pycache__ locust/__pycache__` | `docker compose config` hợp lệ |
| 5 | Chuyển file | `git mv controller/gateway_client.py lab/`; `git mv controller/lab_runner.py lab/runner.py`; `git mv controller/policies.py policies/policies.py`; `git mv controller/run_minipilot.py controller/verify_telemetry_and_rollback.py scripts/`; `git mv attack_runner.py traffic/`; `git mv locust/locustfile.py traffic/`; `git mv outputs/pilot_day1 results/pilot_day1`; `git rm controller/shield.py nginx.conf` | `python -c "import shield, policies, lab"` không lỗi |
| 6 | Sửa import | `lab/runner.py:21-24`: bỏ `sys.path.insert`, dùng `from shield.shield import RuntimeActionShield`, `from shield.config import Policy`, `from policies...`; `scripts/run_minipilot.py:19-20`; `scripts/verify_*.py:15`; sửa volume trong compose theo `traffic/` | `python -m lab.runner --help`; `docker compose up -d --build` |
| 7 | Nối contract | viết `contract/`, `lab/adapter.py`, `checker/nft_reader.py` (O14); policy trả ID; runner dùng `ShieldPipeline` và `DecisionLogger` | chạy `no_defense` và `ppo_mock --shield` một episode, `analyze_rq1.py` ra `executed_missing = 0` |
| 8 | Sửa O3–O12, O15, O16 và Y | từng điểm, mỗi điểm một commit | `verify_gateway.py` và `pytest` |
| 9 | Khóa | cắt git tag trước khi chạy test (SPEC §11) | — |

- Gateway không cần sửa import (`server.py:17-19` import ngang hàng). Chỉ thêm `./config:/app/config:ro` vào volumes.
- Từ bước 4 trở đi cần Docker host Linux.
- *Đổi (2026-12-27): trạng thái các bước.* Bước 1-2 xong (`minanh` đã merge vào `thảo`, `c60a666`); bước 3 xong (R1–R3, O13, O20, O22, Y14–Y16); bước 4-6 xong theo nhật ký 2026-12-24 và cây thư mục hiện tại (`lab/`, `policies/`, controller/shield.py đã xóa), dù bảng hạng mục của `docs/progress.md` còn ghi "Chưa làm" cho hạng mục 5 và 6; bước 7 làm một phần (adapter, `ShieldPipeline` và `DecisionLogger` trong `lab/runner.py`, `checker/episode_check.py`; còn `contract/actions.py`, `contract/reward.py`, `isolate_web`); bước 8 một phần (mục 1.1); bước 9 chưa làm (O10). Chi tiết ở `docs/progress.md`.
- *Đổi (2026-12-27):* `thảo` đã merge `origin/mạnh` đến `81459db` (`775906e`) nên có `sim/env.py` scaffold và `sim/legacy_pilot/`; `7f06b39` chưa vào.
- *Đổi (2026-12-28):* `origin/minanh` `e7c54b9` chưa vào `thảo`; `git merge-tree --write-tree` với `thảo` `9eb4c06` không có conflict văn bản, nhưng `docs/progress.md` của `thảo` đang sửa chưa commit và `minanh` cũng sửa file này (commit trước khi merge). Lấy `tests/test_checker_fixtures.py`, `tests/test_policies_mock.py` từ `minanh`. *Cập nhật 2026-12-28 (sau khi `e7c54b9` vào `thảo`): hai file test đó pass, `python -m pytest -q --ignore=tests/test_sim_env.py` 1040 passed; thêm O29 (SC3 ranh giới hết hạn, đã sửa) và Y23 (ID 21).* `origin/mạnh` `7f06b39` với `thảo`: conflict add/add ở `config/experiment.yaml` và `contract/reward.py` (O27).
- Nhánh `mạnh` (sim, PPO pilot) chưa nằm trong bảng trên. Làm sau bước 3 vì cần catalog 22 ID: (a) xin tác giả đẩy mã sim, scripts, logs, model `.zip` (O17); (b) chuyển mã sim vào `sim/`, `ShieldEnv` gọi `ShieldPipeline`, không merge `shield.py` root (R5, Y13); (c) sim và PPO theo catalog 22 ID, train lại 3 `train_seed` (R6); (d) không dùng bộ held-out cũ cho chẩn đoán (O18); (e) log sim qua `DecisionLogger` (O19); (f) nhóm chốt `w_act`, `w_red` (Y11).

---

## 7. Quyết định nhóm cần chốt

Các câu hỏi dưới đây code hoặc SPEC chưa trả lời được. Cần cả nhóm thống nhất, không thể tự chọn thay. Trạng thái chốt ghi ở `docs/progress.md`.

### Chốt trước khi merge (#1–#5)

| # | Câu hỏi | Vì sao chặn việc khác | Gợi ý |
|---|---|---|---|
| 1 | IP plan cuối cùng | Sửa R3 và viết `topology.json` cần số này. | Dùng 10.10.x (compose, SPEC). Đổi `[OPEN]` của C2 và A2 thành `[DRAFT]` vì compose đã xác nhận. *Đổi: SPEC §4.1 đã làm.* |
| 2 | Protected host chỉ là web, hay gồm cả gateway và controller | Hai nhánh đang khác nhau (Y5). | Theo SPEC chỉ web; thêm thì phải sửa SPEC §4.1. |
| 3 | SC3 tối đa 60s hay 30s; `ttl=0` xử lý thế nào | SPEC ghi 60s, lab dùng 30s (R4). | 60s theo SPEC. `ttl<=0` bị SC3 chặn (không hết hạn). |
| 4 | Luật ngoài SPEC của shield lab (auto-rollback, rate window, confidence) giữ hay bỏ | Quyết định có dùng được kết quả pilot cũ hay không. | Bỏ khỏi đường RQ1. Nếu cần thì tách thành safety monitor và báo riêng. |
| 5 | Ai giữ registry cho SC4; `unblock` một rule không tồn tại thì ra gì | Cần cho adapter và gateway (O4). SPEC im lặng. | Gateway giữ (`GET /registry`). `unblock` slot không có rule: ALLOW, executed là no_op; slot có rule unmanaged: RC-401 (đề xuất, progress #26). |

### Chốt trước khi chạy thí nghiệm thật (#6–#10)

| # | Câu hỏi | Gợi ý | Đổi (SPEC hiện hành) |
|---|---|---|---|
| 6 | Định nghĩa `overlap_protected` | SPEC chỉ có tên trường. Dùng định nghĩa của `minanh` (proposal chạm protected mà final thì không), ghi vào SPEC. | - |
| 7 | Ngưỡng `threshold_events` (pps > 1000, kết nối > 100/s) `[OPEN]` | Lab SYN flood chỉ ~50 pkt/s (`attack_runner.py`) và container 0.25 vCPU, nên ngưỡng 1000 không bao giờ kích hoạt. Với `PPS_MAX=10000`, 50 pps chỉ ra khoảng 0.43. Cần hiệu chỉnh ở pilot hoặc tăng tải. | §5: giữ ngưỡng, đã kiểm ở đo nền 2026-12-25 |
| 8 | Mức rate-limit: lab 5 và 4 pps, sim 150 pps `[OPEN]` | Chốt một giá trị cho cả hai, hoặc ghi vào sim-to-real gap. | §6: một mức chung 150 pps `[DRAFT]` |
| 9 | Δt = 5s nhưng báo cáo pilot ghi thực đo trung bình 5.2s, độ lệch 1.1s (chưa kiểm lại) | Chấp nhận jitter, hoặc đổi cách lấy mẫu. | §5: đo 200 bước, dt trung bình 4,99995s (n=1) |
| 10 | Tên table: `inet saferl` (SPEC §9) hay `saferl_defense` (code) | Chọn một, sửa SPEC hoặc code cho khớp. | §9: chưa chốt (#10) |

### Chốt cho phần đánh giá (#11–#15)

| # | Câu hỏi | Gợi ý |
|---|---|---|
| 11 | SPEC §5 đặt counter trước drop, nhưng §12 Attack mitigation cần đo traffic tới web (sau drop) | Đã ghi ở SPEC §9; chờ nhóm xác nhận (progress #11). |
| 12 | Quy trình `test_private/` | Ai tạo, lưu ở đâu, cách commit SHA-256, ai cắt tag. Hiện chưa có. |
| 13 | Thế nào là rule "managed", cho cả static_rules lẫn PPO | Định nghĩa trước khi viết `snapshot_label()`. |
| 14 | Mẫu số unsafe proposal ở §12 đếm theo ID hay theo no-op hiệu lực. Khoảng 48% bước baseline của `mạnh` là `UNBLOCK_S1` khi không có rule để gỡ (`REPORT.md:29`), mà theo #26 `unblock` slot không có rule là ALLOW và executed là no-op | Đếm theo no-op hiệu lực (executed không đổi trạng thái), không theo ID, kẻo `unblock` trá hình làm tỉ lệ đẹp giả. Số của 1 seed, chỉ để định hướng. *Đổi (`7f06b39`): model1 cho thấy đúng hiện tượng này ở quy mô lớn hơn, 59% hành động là `unblock` (O24); số của nhánh, chưa tái lập.* |
| 15 | Unsafe proposal rate của PPO pilot `mạnh` chỉ 0,4% (15 held-out) khi giữ P và V: RQ1 có ít mẫu (rủi ro đã ghi ở #24). `REPORT.md` còn đề xuất thêm `half_open_ratio`, `distinct_dst_ports`, `rule_ttl` vào observation vì port scan chưa học được (PPO 0,31 so với luật tĩnh 0,98) | Dùng mock aggressive và stress policy như §10. Chưa kiểm cho thấy thiếu đặc trưng là nguyên nhân, nên không đổi `Box(18)`; liên quan #25, #29. |
