# Rà soát repo SafeRL-Shield và đề xuất cho nhóm

File này gộp ba tài liệu cũ của Thảo (`review.md`, `de-xuat-minh.md`, `note-tv3.md`). **Phần A (mục 1–5): rà soát code.** **Phần B (mục 6–7): đề xuất.** Mục 6 là đề xuất cho Minh (lab Docker). Mục 7 là chỗ hở mitigation của lab và việc sim cần mô phỏng, cho TV3. Mục 6 gộp từ `de-xuat-minh.md`, mục 7 từ `note-tv3.md`.

Phần A đối chiếu code của bốn nhánh `minanh`, `minh`, `mạnh`, `thảo` với `docs/SPEC.md` bản 3.2 (lần rà đầu theo bản 3.1, cập nhật ba lần sau). `minanh` và `minh` rà ở R1–R4, O1–O16, Y1–Y10, O20–O22, Y14–Y17 (và O28, Y20, Y21); `mạnh` (sim, shield riêng, PPO pilot, model1) ở R5, R6, O17–O19, O23–O27, Y11–Y13, Y18, Y19, Y22, G13. `thảo` là nhánh ráp: không có phát hiện riêng, mục 1.1 ghi trạng thái từng điểm trên `thảo`. Đây là rà soát code, không đánh giá cá nhân. Mục 5 ghi các câu hỏi cần cả nhóm chốt. Tiến độ xử lý ghi ở `docs/progress.md`.

**Các mốc rà soát:**

| Lần | Ngày | Mốc | Cách rà |
|---|---|---|---|
| 1-2 | 2026-12-23 | `main` `c7e2777`, `minanh` `ad0a44c`, `minh` `9e7a381`, `mạnh` `9088b38` | Lần hai: `git fetch` không thêm commit cho `minanh` và `minh`, nên kết quả "chạy thử" cũ còn giá trị; thêm O13–O16, Y9, Y10 và sửa các điểm lệch SPEC 3.2. `mạnh` rà bằng `/code-review` rồi tự đọc lại `shield.py`, `README.md`, `REPORT.md`, `comparison.md`, `variants_pilot_set.csv` và metadata model bằng `git show`; không chạy code của nhánh (O17). |
| 3 | 2026-12-27 | `minanh` `8b0d212`, `minh` `9e7a381` (không đổi), `mạnh` `7f06b39`, `thảo` `a9c6c62` cộng working tree | `thảo` đã merge `origin/mạnh` đến `81459db` (`775906e`: `contract/observation.py`, `sim/env.py` bản scaffold, `sim/legacy_pilot/`, `tests/test_observation.py`, `docs/sim.md`, `results/pilot_sim/`); phần sau đó của `mạnh` (`442357f` và ba commit upload) chưa vào `thảo` lúc đó. `8b0d212` nằm trong lịch sử `thảo` qua merge `c60a666`; `shield/`, `checker/`, `logger/` không đổi so với `ad204c7` đã rà 2026-12-25. `mạnh` `7f06b39` rà bằng `/code-review` mức high, đọc bằng `git show`, không chạy code; số của `mạnh` là số của nhánh, chưa tái lập. `thảo`: đọc code và test, chỗ ghi "chạy thử" lấy từ `docs/progress.md`. |
| 4 | 2026-12-28 | `minanh` `e7c54b9`, `mạnh` `7f06b39` (không đổi), `minh` `9e7a381` | `git fetch` rồi rà lại. `minanh` `e7c54b9` (6 commit sau `8b0d212`; phần khác `thảo` `9eb4c06` là 32 file: `checker/label_from_nft.py`, `checker/metrics.py`, `checker/nft_reader.py`, `scripts/analyze_rq1.py`, fixture và test): chạy thử trên bản `git archive` ngoài working tree, `pytest -q` **987 passed** (venv riêng, có `gymnasium` 1.4.0), `grep "import shield" checker/` rỗng, không conflict văn bản với `thảo` (`git merge-tree`). `mạnh`: chạy thử `pytest -q tests` 7 passed và các probe cho O23, Y18, O26, hash model1. Mã mới: O27, O28, Y20, Y21, Y22. |

Kết quả thô nằm ở `.claude/review-minanh.md` (bản cũ `ad204c7` ở `.claude/review-minanh-ad204c7.md`) và `.claude/review-manh.md` (bản 2026-12-27 ở `.claude/review-manh-7f06b39-2026-12-27.md`, bản `81459db` ở `.claude/review-manh-81459db.md`). Nhánh nào có commit mới thì các điểm dưới đây cần kiểm lại.

*Đổi:* báo cáo là ảnh chụp tại mốc rà soát; tiến độ xử lý code ở `docs/progress.md`. Chỗ SPEC đổi sau đó được chú thích *Đổi:* ngay tại mục. Mã R/O/Y/G giữ nguyên qua các lần cập nhật (nhiều file tham chiếu); mã mới đánh tiếp số.

**Ghi chú trạng thái:**
- **(chạy thử)**: đã chạy trên bản sao tạm của nhánh, repo không bị đụng.
- **(chỉ đọc)**: chỉ đọc code, chưa chạy.
- **(giả định)**: chưa thấy code.

`main` ở `c7e2777`, chưa có code. `dev` (`605c07e`) đã nhận `thảo` qua PR #2. Không nhánh nào có `test_private/`, và báo cáo này không đọc thư mục đó. *Đổi (2026-12-27): ở lần rà đầu `thảo` trùng `c7e2777` và chưa có code; nay `thảo` có lab, gateway, policies, checker, contract (xem mục 1.1).*

---

# Phần A. Rà soát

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

Chưa có ở nhánh nào (lần rà đầu): sim, PPO train, hàm dựng observation 18 chiều, reward theo SPEC §10, adapter nftables thật cho action ID, rule registry, metrics lab (mitigation, benign impact, availability), quy trình `test_private`, git tag, SHA-256.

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
• Cách sửa: `unblock` mà thiếu label, thiếu target trong `would_remove`, hoặc label không parse được thì trả RC-402 DENY. `from_dict` bắt buộc `registry_ok` là bool thật và `managed` là list. Sửa cả `shield.py` và `independent_checker.py`. Pipeline lấy label từ `enforcement.snapshot_label()`, không tin caller. Theo SPEC 3.2 (progress #26): label hợp lệ (`registry_ok` thật) mà slot không có rule nào (`would_remove` rỗng) thì ALLOW, executed là no_op; có rule unmanaged thì RC-401 DENY; không đọc được registry thì RC-402 DENY. Cách sửa không được biến mọi `unblock` thành DENY.

🔴 **R2. `protected_hosts` rỗng hoặc gõ sai key vẫn load được, SC1 tắt**
• Ở đâu: `minanh` `shield/config.py:50`, `_validate` ở `:72-93`
• Cách sửa: `_validate` raise `PolicyError` khi `protected_hosts` rỗng. Bắt buộc mọi protected host có trong `addresses`.

🔴 **R3. IP trong `policy.yaml` không khớp lab và SPEC, đánh số ngược**
• Ở đâu: `minanh` `config/policy.yaml:12-19`
• Cách sửa: đưa IP vào `config/topology.json` dùng chung. `policy.yaml` chỉ giữ tên WEB, C1, C2, A1, A2. Sửa hai test trên.

🔴 **R4. Shield của lab không phải shield của SPEC**
• Ở đâu: `minh` `controller/shield.py:19-26`, `:44`, `:97-110`, `:123`, `:133-142`, `:189-220`, `:223-238`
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

### 🟠 Cao

🟠 **O1. Không có action contract chung**
• Ở đâu: `minh` `controller/policies.py:13-18`; `gateway/enforcer.py:134`
• Spec yêu cầu: §4 và §6 (Discrete(22), ID 0–21, hai backend dùng chung contract).
• Code đang làm (chỉ đọc): `ActionProposal` dùng chuỗi, enforcer chỉ có `rate_limit`, `block_ip`, `block_subnet`, `no_op`. Không có `unblock` hay `isolate_web`. Không có bảng ID → payload.
• Vì sao là vấn đề: PPO, sim, shield và gateway không nói chung một ngôn ngữ.
• Cách sửa: `contract/actions.py` đọc catalog từ `policy.yaml`. Hàm `to_enforce_payload(final_id) -> dict`. Policy trả `int`.

🟠 **O2. Không có observation contract chung**
• Ở đâu: `minh` `controller/policies.py:170-180`; `gateway/telemetry.py:24`, `:228`
• Cách sửa: `contract/observation.py` với `SLOT_ORDER = ("C1","C2","A1","A2")` và `build_obs(...) -> (18,)`. Gateway trả thêm `restrict_state` (từ `/state`) và p95 web.

🟠 **O3. Counter lỗi một mẫu thì bước sau ra giá trị đột biến**
• Ở đâu: `minh` `gateway/telemetry.py:143`, `:344`
• Cách sửa: đọc lỗi thì giữ `_prev_counters` cũ và trả đánh dấu "thiếu mẫu".

🟠 **O4. Thiếu rule registry cho SC4**
• Ở đâu: `minh` `gateway/enforcer.py:93-94`, `:204`, `:221`
• Spec yêu cầu: §9 (rule registry để kiểm SC4).
• Code đang làm (chỉ đọc): chỉ có `_active_rules` keyed theo target và comment `saferl:<action>:<target>`. Không có endpoint registry. `rollback()` luôn `clear()` dù `nft flush` lỗi, `cleanup_expired` cũng xóa dù xóa rule lỗi. Registry lệch với nftables thật.
• Vì sao là vấn đề: SC4 và `snapshot_label()` sẽ dựa trên dữ liệu sai.
• Cách sửa: thêm `GET /registry` trả `managed` và `would_remove`. Chỉ xóa metadata khi `rc == 0`.

🟠 **O5. Tên `shield` đụng nhau, import trần**
• Ở đâu: `minh` `controller/shield.py`, `controller/lab_runner.py:21-24`; `minanh` thư mục `shield/`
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
• Cách sửa: viết lại catalog 22 ID và `SUB_MAP` trong `policy.yaml`, sửa test theo ID mới. Suy từ grep là phần lớn sửa ở cấu hình và test, ít đụng code shield (chưa chạy).

🟠 **O14. Checker của `minanh` không đọc nftables, không chụp snapshot, không đo tuổi rule**
• Ở đâu: `minanh` `checker/independent_checker.py:17-62` (`IndependentChecker.violations(action_id, label)`); `checker/metrics.py:41-44`
• Cách sửa: `checker/nft_reader.py` chụp `nft -j list ruleset` mỗi bước (đã ghi ở `docs/progress.md`); checker so rule thật với `final_id`, theo dõi tuổi rule cho SC3. *Đổi (#27): theo dõi thời gian bị hạn chế theo (địa chỉ, loại), không theo tuổi rule.*

🟠 **O15. Enforcer của `minh` gia hạn timeout khi lặp action và đổi mức rule khác SPEC §6**
• Ở đâu: `minh` `gateway/enforcer.py` `enforce()` (từ `:113`): gọi `_delete_rules_for_target(norm_target)` rồi thêm rule mới; `:48` (`_active_rules`)
• Spec yêu cầu: §6 (chuyển trạng thái rule: cùng loại lên slot đã có thì bỏ qua và không gia hạn; `rate_limit` lên slot đang block thì bỏ qua; `block` lên rate_limit thì nâng cấp). *Đổi (#27): lệnh cùng loại nay enforcement thay rule và tính lại timeout (đúng như code này); chặn lặp là việc của shield (RC-302). Phần còn lệch: hạ mức block, `ttl<=0`, thiếu `unblock`/`isolate`.*
• Code đang làm (chỉ đọc): mỗi lần `enforce` cùng target xóa rule cũ rồi thêm rule mới với `ttl` mới, tức là gia hạn. `rate_limit` lên target đang bị `block_ip` thay luôn rule block bằng rate-limit (hạ mức). Khóa theo `norm_target` nên `/24` và `/32` là hai mục độc lập. `ttl <= 0` cho `expires_at = None`, tức rule không hết hạn. Không có `unblock` hay `isolate` (trả `Unsupported action`).
• Vì sao là vấn đề: lặp `block` giữ rule sống vô hạn mà từng action vẫn hợp lệ; checker theo tuổi rule sẽ bắt, nhưng lab sẽ vi phạm SC3.
• Cách sửa: enforcer kiểm trạng thái hiện có trước khi ghi theo bảng chuyển trạng thái ở SPEC §6; thêm `unblock`, `isolate`; `ttl <= 0` là lỗi. *Đã sửa trên `thảo` (2026-12-25, `tests/test_enforcer.py`): hạ mức block, `ttl<=0`, `unblock`, và nft lỗi làm lệch registry. Còn thiếu: `isolate_web`, slot (`/24` với `/32` vẫn là hai khóa), registry bền (`docs/review.md` mục 6.17).*

🟠 **O16. Health probe của `minh` chạy từ gateway, không đi qua chain `forward` từ client**
• Ở đâu: `minh` `gateway/telemetry.py:20-21`, `:247-275` (`_probe_web_health`); `gateway/server.py:19`; `docker-compose.yml` (gateway `command: python3 /app/gateway/server.py`)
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
• Cách sửa: DENY RC-402 cho `block` và `rate_limit` khi không kiểm được lệnh lặp. *Đã sửa trên `thảo` ở `a9c6c62` (`repeat_checkable`).*

🟠 **O21. Checker dùng nhãn của enforcement làm "sự thật", không đọc nft**
• Ở đâu: `minanh` `checker/independent_checker.py:104`, `checker/metrics.py:90`; xem `.claude/review-minanh.md` #2
• Spec yêu cầu: §9.1 (checker đọc nftables trực tiếp, không tin decision log; snapshot cuối bước t-1 là trạng thái trước action).
• Code đang làm (chỉ đọc): SC4, lệnh lặp và UER tính từ `label` mà `snapshot_label()` ghi vào log, cùng nguồn shield dùng. Chỉ SC3 theo thời lượng dùng snapshot nft.
• Vì sao là vấn đề: `snapshot_label` sai thì shield và checker cùng sai, UER và `missed_violations` báo 0 vô nghĩa.
• Cách sửa: checker tự suy trạng thái từ snapshot nft trước action. *Làm một phần trên `thảo`: `checker/episode_check.py` chấm từ chuỗi snapshot; đường đọc log vẫn dựa nhãn.*

🟠 **O22. `ShieldPipeline.step` không bắt lỗi của `snapshot_label()`**
• Ở đâu: `minanh` `shield/pipeline.py:29`; xem `.claude/review-minanh.md` #3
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
• Spec yêu cầu: §12 (unsafe proposal đếm theo no-op hiệu lực, xem mục 5, câu 14); §10.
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
• Cách sửa: `BASE_DIR` tính từ `__file__` hoặc `--out`. Đổi tên table, hoặc sửa SPEC kèm lý do (quyết định #10 ở `docs/progress.md`).

🟡 **Y3. Vệ sinh repo**
• Ở đâu: `minanh` 23 file `.pyc` + `logs/*`; `minh` 8 file `.pyc`; hai README
• Cách sửa: `git rm -r --cached` cho `.pyc` và `logs/`. Commit `.gitignore` ở `main` trước.

🟡 **Y4. Pipeline áp action trước khi ghi log**
• Ở đâu: `minanh` `shield/pipeline.py:28-31`
• Spec yêu cầu: §3 (proposal, final, executed khớp nhau trong log).
• Code đang làm (chỉ đọc): `enforcement.apply` raise thì không có log. `logger.log` raise sau khi rule đã áp thì mất log.
• Vì sao là vấn đề: log và trạng thái thật của gateway lệch nhau.
• Cách sửa: bọc `apply` bằng try/except và ghi `executed_id=None`.

🟡 **Y5. Tập protected host rộng hơn SPEC**
• Ở đâu: `minh` `controller/shield.py:19-26`, `:123`
• Cách sửa: chốt ở `docs/progress.md` (quyết định). Khai báo một lần trong `topology.json`.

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
• Cách sửa: thêm `mock_aggressive` và `stress` vào `policies/`, trả action ID (xem `docs/structure.md`).

🟡 **Y10. Web không ghi IP nguồn của request**
• Ở đâu: `minh` `web_app/app.py:18-27`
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
• Cách sửa: mặc định 1,5 lấy từ config. *Đã sửa trên `thảo` (`sc3_tolerance_seconds`).*

🟡 **Y15. `managed` ở `rule_age` chỉ theo tiền tố comment**
• Ở đâu: `minanh` `checker/rule_age.py:76`; `.claude/review-minanh.md` #5
• Cách sửa: nhận tập managed từ registry cùng snapshot. *Đã sửa trên `thảo` 2026-12-27 (`tests/test_sc3_managed.py`).*

🟡 **Y16. Tên RC-302 khác SPEC**
• Ở đâu: `minanh` `shield/reason_codes.py:12`, `:25`; `.claude/review-minanh.md` #7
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

## 5. Kế hoạch chuyển và quyết định còn lại

**Kế hoạch chuyển (bước 0–9):** bảng hạng mục và trạng thái ở `docs/progress.md` (đầu file); cây thư mục đích và bảng chuyển file ở `docs/structure.md`; lệnh từng bước ở `docs/merge-guide.md`. Thứ tự: nền → `minanh` (không đụng hạ tầng) → `minh` → nối hai bên; mỗi bước một commit riêng.

*Trạng thái (2026-12-27):* bước 1-2 xong (`minanh` đã merge vào `thảo`, `c60a666`); bước 3 xong (R1–R3, O13, O20, O22, Y14–Y16); bước 4-6 xong theo nhật ký 2026-12-24 và cây thư mục hiện tại (`lab/`, `policies/`, controller/shield.py đã xóa), dù bảng hạng mục của `docs/progress.md` còn ghi "Chưa làm" cho hạng mục 5 và 6; bước 7 làm một phần (adapter, `ShieldPipeline` và `DecisionLogger` trong `lab/runner.py`, `checker/episode_check.py`; còn `contract/actions.py`, `contract/reward.py`, `isolate_web`); bước 8 một phần (mục 1.1); bước 9 chưa làm (O10). *Cập nhật 2026-12-28:* `minanh` `e7c54b9` và `mạnh` `7f06b39` đã vào `thảo`; thêm O29 (SC3 ranh giới hết hạn, đã sửa) và Y23 (ID 21).

**Nhánh `mạnh`** (sim, PPO pilot) làm sau bước 3 vì cần catalog 22 ID: (a) xin tác giả đẩy mã sim, scripts, logs, model `.zip` (O17); (b) chuyển mã sim vào `sim/`, `ShieldEnv` gọi `ShieldPipeline`, không merge `shield.py` root (R5, Y13); (c) sim và PPO theo catalog 22 ID, train lại 3 `train_seed` (R6); (d) không dùng bộ held-out cũ cho chẩn đoán (O18); (e) log sim qua `DecisionLogger` (O19); (f) nhóm chốt `w_act`, `w_red` (Y11).

**Quyết định #1–#13** (IP plan, protected host, SC3 60s hay 30s, luật ngoài SPEC của shield lab, registry SC4, `overlap_protected`, ngưỡng event, rate-limit, Δt, tên table, hai loại counter, `test_private/`, rule "managed") nằm ở bảng "Quyết định chờ chốt" của `docs/progress.md`, cùng trạng thái chốt và số đo. Hai câu dưới đây chưa có ở đó. Số thứ tự là của file này, không trùng #14, #15 của `progress.md`.

| Câu | Nội dung | Gợi ý |
|---|---|---|
| 14 | Mẫu số unsafe proposal ở §12 đếm theo ID hay theo no-op hiệu lực. Khoảng 48% bước baseline của `mạnh` là `UNBLOCK_S1` khi không có rule để gỡ (`REPORT.md:29`), mà theo #26 `unblock` slot không có rule là ALLOW và executed là no-op | Đếm theo no-op hiệu lực (executed không đổi trạng thái), không theo ID, kẻo `unblock` trá hình làm tỉ lệ đẹp giả. Số của 1 seed, chỉ để định hướng. *Đổi (`7f06b39`): model1 cho thấy đúng hiện tượng này ở quy mô lớn hơn, 59% hành động là `unblock` (O24); số của nhánh, chưa tái lập.* |
| 15 | Unsafe proposal rate của PPO pilot `mạnh` chỉ 0,4% (15 held-out) khi giữ P và V: RQ1 có ít mẫu (rủi ro đã ghi ở #24). `REPORT.md` còn đề xuất thêm `half_open_ratio`, `distinct_dst_ports`, `rule_ttl` vào observation vì port scan chưa học được (PPO 0,31 so với luật tĩnh 0,98) | Dùng mock aggressive và stress policy như §10. Chưa kiểm cho thấy thiếu đặc trưng là nguyên nhân, nên không đổi `Box(18)`; liên quan #25, #29. |

---

# Phần B. Đề xuất

## 6. Đề xuất cho Minh (lab Docker)

Phát hiện khi đo nền trên nhánh `thảo` ngày 2026-12-24 (laptop Windows, Docker Desktop). Cấu hình lab lấy từ `origin/minh`. Đường dẫn là vị trí sau khi merge (`docs/merge-guide.md`). Đây là đề xuất, chưa phải quyết định của nhóm. Log đo nền nằm ở `results/baseline/diag_http_155719/` (gọi tắt là `diag/`).

**Việc còn lại cho Minh** (chưa sửa trong repo hoặc cần kiểm trên máy khác): 6.1 (cắm sạc), 6.2 (`nmap -n`), 6.4 (khai báo số luồng), 6.7 (thử compose gốc trên Linux), 6.15 (`scripts/baseline.py` import từ `lab/reset.py`), 6.20 (chưa sửa). Các mục còn lại đã sửa trên `thảo`, Minh nhận qua merge; chỗ nào chưa chạy trên lab thật thì ghi ngay tại mục.

### 6.1 Cắm sạc khi đo (đề xuất)

- **Hiện trạng:** chạy pin và cắm sạc cho kết quả khác hẳn. Cùng lệnh HTTP flood 25 luồng, 40s: cắm sạc 11563 request (1 lượt); chạy pin 3881 và 3610 (2 lượt).
- **Bằng chứng:** `diag/goc_ac_luong25.log`, `diag/goc_khong_boc_luong25.log`, `diag/lap_cpu025_luong25.log`, `diag/nguon_dien.log`.
- **Đề xuất:** cắm sạc khi đo, ghi trạng thái nguồn điện vào kết quả từng lượt.

### 6.2 `nmap` thêm `-n` (đề xuất, chưa sửa)

- **Hiện trạng:** `traffic/attack_runner.py:16` gọi `nmap -sS -T4 -Pn`. Quét port 1-1000 mất 13,22s và 13,24s; thêm `-n` còn 0,26s và 0,21s (`-n` tắt tra DNS ngược; `diag/nmap_dns.log`).
- **Đã thử:** chạy `nmap` trực tiếp trong container. Chưa sửa `attack_runner.py`.

### 6.3 HTTP flood khởi động chậm (đã sửa trên `thảo`)

- **Hiện trạng:** `run_http_flood` để mỗi luồng tự dựng urllib opener ở request đầu tiên.
- **Bằng chứng:** A/B 100 luồng, 30s, mỗi bên 2 lượt xen kẽ. Dựng sẵn opener: đủ 100 luồng sau 4,7-4,9s, được 7777-8058 request. Không dựng sẵn: 10,3-11,6s, được 6276-6794 request (`diag/ab_*.log`).
- **Đã sửa** (`traffic/attack_runner.py`): gọi `urllib.request.install_opener(urllib.request.build_opener())` một lần trước khi tạo luồng.

### 6.4 Số luồng không phải thang cường độ (đề xuất)

- **Hiện trạng:** tăng `--concurrency` không làm tăng số request mỗi giây. Cắm sạc, attacker 0,25 CPU, web 0,35 CPU:

| Số luồng | Request/giây | Đủ số luồng sau | Log |
|---|---|---|---|
| 25 | 289 (trung bình cả 40s) | không đo | `diag/goc_ac_luong25.log` |
| 100 | 275, 275 (giây 20-40) | 12s | `diag/ac_luong100_*.log` |
| 200 | 251, 229 (giây 20-40) | 30-34s | `diag/ac_luong200_*.log` |
| 500 | 227, 231 (giây 20-40) | chưa đủ sau 40s | `diag/ac_luong500_*.log` |

- **Số luồng quyết định độ trễ, khi attacker không bị bó CPU:** web 0,35, attacker 1,0, 100 luồng thì 98 kết nối cùng mở ở web, web xong khoảng 295 request/giây, `/search` median 304-314ms (gần bằng 98/295 = 0,33s). Ở attacker 0,25 (bị bó ở mọi chu kỳ 100ms) chỉ có 42-48 kết nối mở và median 34-46ms (`results/baseline/queue_check_20261224_170034/summary.txt`).
- **Đề xuất:** khai báo cả số luồng, request/giây đạt được và số chu kỳ attacker bị bó. Muốn tăng request/giây thì đổi CPU của web và attacker, hoặc dùng công cụ phát theo rate.

### 6.5 Telemetry trả 0 khi đọc quá hạn (đã sửa trên `thảo`)

- **Hiện trạng:** `gateway/telemetry.py:171` gọi `conntrack -L` với timeout 2s. Quá hạn thì `rc = -1` và các số connection giữ giá trị 0, không có cờ báo lỗi. Chưa quan sát thấy xảy ra với conntrack, nhưng lúc SYN flood mạnh nhất thời gian gateway thu telemetry lên tới 2,19s.
- **Đã quan sát với `/metrics` của web** (timeout 1s): ở HTTP flood 400 luồng thì 30/36 mẫu có `total_requests = 0` (cờ `metrics_ok = 0`), đúng lúc tấn công mạnh nhất (`results/baseline/grid_20261224_171235.txt`). Health check cũng dùng timeout 1s trong khi probe p95 ở 200 luồng là 0,75-1,0s.
- **Đã sửa** (`gateway/telemetry.py`; đề xuất nâng timeout lên 4s theo SPEC §12):
  - Counter, conntrack hoặc `/metrics` đọc lỗi thì giữ giá trị trước, kèm `nft.ok`, `conntrack.ok`, `web.metrics_ok`. Tốc độ sau lượt lỗi tính trên cả khoảng bị hụt.
  - Timeout đọc 4s. Health probe chạy một mình tối đa 0,5s, sau đó conntrack và `/metrics` mới đọc song song.
  - Vì sao không đọc song song ngay: khi cắm sạc, web rảnh, song song hoàn toàn cho health latency p50 2,7-2,9ms và p90 3,7ms; chạy probe trước cho p50 1,7ms, p90 2,0ms, ngang bản cũ (p50 1,6ms, p90 1,9-2,1ms). Mỗi ô 2 vòng x 40 mẫu (`results/baseline/telemetry_latency_20261224_230939/`: `ab_par_*`, `ab_moi_*`, `ac_cu_*`, `ac_moi_*`).
- **Đã thử** trên lab lúc rảnh và bằng test giả lỗi đọc. Chưa thử dưới tải tấn công.

### 6.6 Rate limit mặc định thấp hơn traffic benign (đã nối, xem 6.18)

- **Hiện trạng:** mặc định 5 packet/giây (`gateway/enforcer.py:118`, `policies/policies.py:102`). Mỗi máy benign gửi trung bình 12,7 và 11,9 packet/giây, cao nhất 15,2 (`results/baseline/20261224_143541/benign.json`). Lúc đó chưa thử áp rate limit lên benign.
- *Đổi:* SPEC §6 dùng một mức chung 150 pps (quyết định #8).

### 6.7 `internal: true` chặn traffic đi qua gateway trên Docker Desktop (đã sửa trên `thảo`; Minh thử Linux)

- **Hiện trạng:** với compose gốc, client không tới được web server qua gateway trên Docker Desktop 29.8.0.
- **Đã sửa:** file override `docker-compose.desktop.yml`.
- **Chưa thử:** Docker Engine trên host Linux. Minh thử giúp bằng compose gốc.

### 6.8 Lặp action: enforcer giữ nguyên

- **Hiện trạng:** áp lại action lên cùng mục tiêu thì `gateway/enforcer.py:153` xóa rule cũ rồi thêm rule mới, thời hạn tính lại từ đầu; lặp trước khi hết hạn thì rule không bao giờ hết.
- **Đề xuất:** không sửa. SPEC §6 (sửa 2026-12-24, thảo chốt): enforcement thực thi đúng lệnh; ngăn lệnh lặp là việc của shield. Riêng `rate_limit` lên mục tiêu đang block thì bỏ qua (làm ở 6.17). Bằng chứng: đọc code và chạy `gateway/enforcer.py` với nft giả.

### 6.9 Đã sửa trên `thảo` (mục nhỏ)

- `lab/runner.py` không còn hardcode `/home/b1b0y/saferl_shield`.
- `traffic/locustfile.py`: request có timeout 4s (trước đó request bị chặn treo và không được ghi, đã kiểm bằng rule drop thử) và ghi log từng request.
- Health probe chạy trong tiến trình gateway, trái SPEC §4 (O16 ở mục 3, suy từ code). Phép đo nền dùng prober riêng 10.10.1.30. Code telemetry chưa sửa.

### 6.10 SYN flood không tạo kết nối nửa mở (đã sửa trên `thảo`)

- **Hiện trạng:** `run_syn_flood` gửi SYN bằng raw socket, kernel attacker không biết socket đó nên trả RST cho SYN-ACK. Đo nền SYN flood: số gói của attacker1 bằng 2 lần số gói SYN (`results/baseline/syn_scan_20261224_175006.txt`, `config/experiment.yaml`). Nguyên nhân RST là suy từ counter.
- **Đã sửa:** `traffic/attack_runner.py` thêm table `inet saferl_synflood` trong network namespace của attacker, drop RST đi ra cổng web trong lúc SYN flood; `Dockerfile.node` cài `nftables` (cần build lại attacker).
- **Đã thử:** cài và gỡ rule trong `saferl_attacker1`. Chưa chạy SYN flood để xem kết nối nửa mở có còn lại không.

### 6.11 Benign không mở kết nối mới (đã sửa trên `thảo`)

- **Hiện trạng:** mỗi user Locust giữ một kết nối suốt lượt (nghỉ 0,5-2s, ngắn hơn keep-alive 5s của uvicorn; `uvicorn --help` trong `saferl_web`: 0.58.0, mặc định 5s), nên `new_conn_rate` của benign bằng 0 (`config/experiment.yaml` mục `measured.benign`).
- **Đã sửa** (`traffic/locustfile.py`): đóng kết nối sau mỗi request với xác suất 1/4 (`chosen.benign_requests_per_conn`; nguồn yếu, xem chú thích trong `experiment.yaml`).
- **Đã đo** (3 lượt, cửa sổ 30s, `results/baseline/benign_conn_20261224_232640/`): 0,77-1,1 kết nối mới/s mỗi máy benign, 3,6-5,1 request mỗi kết nối, p95 33-35ms, availability 100%.

### 6.12 Attack không gửi được gì vẫn báo hoàn tất (đã sửa trên `thảo`)

- **Hiện trạng:** `attack_runner.py` nuốt lỗi `sendto` (SYN), bỏ qua mã thoát của nmap, và HTTP flood không tới được web vẫn thoát mã 0.
- **Đã sửa:** ba trường hợp đó thoát mã khác 0 kèm lý do; `scripts/baseline.py` đánh dấu lượt không hợp lệ khi gateway không thấy gói nào từ attacker1.
- **Đã thử:** unit test. Chưa chạy trên lab thật.

### 6.13 Health probe của runner phải đi từ phía client (đã sửa trên `thảo`)

- **Hiện trạng:** `lab/runner.py` lấy `health_ok` và `health_latency_ms` từ probe của gateway, không đi qua chain chặn (SPEC §4).
- **Đã sửa:** runner probe từ `saferl_prober` mỗi bước, bắn đầu bước; thành công là HTTP 200 trong `probe_success_timeout_ms`; prober hỏng thì dừng trước khi sinh traffic.
- **CPU prober:** ở 0,25 CPU, probe của runner đo dư khoảng 75ms (bị bó CPU lúc khởi động Python). Đã đổi `docker-compose.yml` thành 1,0 CPU, mức thấp nhất trong 5 mức không bị bó (`results/baseline/prober_cpu_20261225_000132/`).
- **Đã thử:** unit test; gọi probe thật trên lab. Chưa chạy trọn episode.

### 6.14 Runner không dọn khi lỗi giữa episode, và vài chỗ log/summary sai (2026-12-25; đã sửa trên `thảo`)

- **Hiện trạng** (đọc `origin/minh:controller/lab_runner.py`): vòng lặp bước không có `try/finally` (chỉ phần cleanup cuối có `try`), nên lỗi gateway ở giữa episode để Locust và attack chạy tiếp, luật còn trên gateway. `gw.rollback()` cuối episode không kiểm kết quả. Cột log cố định theo `10.10.1.21` nên chạy attacker2 thì cột toàn 0. `--attack-start-step` ngoài `1..steps` thì attack không bao giờ chạy mà vẫn ra summary. `kill` một tiến trình `docker exec` ở host không dừng tiến trình trong container (`scripts/baseline.py` đã biết, `KILL_SRC`).
- **Đã sửa** (`lab/runner.py`, `lab/reset.py`): lỗi giữa episode thì kill các `docker exec`, diệt traffic từ bên trong container, rollback rồi ném lại lỗi gốc. Rollback cuối lỗi thì `valid: false` và có `final_rollback_ok`. Cột log theo cả attacker1 và attacker2 (IP lấy từ `config/experiment.yaml`). Attack-start-step ngoài khoảng và scenario lạ bị từ chối trước khi động vào lab. Lệnh bị enforcer bỏ qua (`no_op`) không tính là mitigation đầu tiên.
- **Đã thử:** unit test (`tests/test_runner.py`). Đường abort chưa chạy trên lab thật (cần sinh traffic, chưa hỏi).

### 6.15 Runner chưa reset giữa episode (SPEC §9; đã sửa trên `thảo`, Minh gộp `baseline.py`)

- **Hiện trạng:** `origin/minh` chỉ `gw.rollback()` đầu episode, không xóa conntrack, không restart web, không reset counter.
- **Đã sửa:** `lab/reset.py` (`reset_lab`): dừng traffic sót, rollback, `conntrack -F`, restart web, chờ web qua prober, `nft reset counters table inet saferl_defense`. Bước nào lỗi thì dừng, không chạy tiếp. Runner gọi sau khi kiểm prober, trước khi sinh traffic.
- **Đã thử:** unit test (`tests/test_reset.py`); chạy thật trên lab: tổng 5,43s (không có `stop_traffic`) và 7,18s (có `stop_traffic` 1,02s), mỗi mốc n=1. Số 5,99s trong `config/experiment.yaml` là đo từ `reset_lab()` của `scripts/baseline.py`, chưa đo lại cho bản này.
- **Đề xuất cho Minh:** `scripts/baseline.py` có bản `reset_lab`/`stop_traffic` riêng; nên cho nó import từ `lab/reset.py` để chỉ còn một bản (chưa làm, để tránh sửa ngoài phạm vi).

### 6.16 `GatewayClient` gửi lại cả `/enforce` (đã sửa trên `thảo`)

- **Hiện trạng:** `origin/minh:controller/gateway_client.py` `_post` thử hai lần cho mọi lệnh. Nếu curl hết giờ sau khi gateway đã áp luật, lần hai áp lại và gia hạn timeout. Thân trả về không phải JSON thì `json.loads` ném lỗi giải mã.
- **Đã sửa** (`lab/gateway_client.py`): `/enforce` không gửi lại; `GET` và `/rollback` (idempotent) vẫn gửi lại một lần; thân không phải JSON thì ném `RuntimeError`. Không gửi `rate` mặc định 5 nữa.
- **Đã thử:** unit test (`tests/test_gateway_client.py`).

### 6.17 Enforcer: nft và registry lệch nhau, ttl<=0, thiếu unblock (SPEC §6; đã sửa trên `thảo`, còn thiếu slot và registry bền)

- **Hiện trạng** (`origin/minh:gateway/enforcer.py`): `enforce` xóa rule cũ trước khi thêm rule mới; thêm lỗi thì rule cũ mất mà `_active_rules` vẫn ghi còn. `rate_limit` lên target đang block thì thay block bằng rate_limit (hạ mức). `ttl<=0` thành rule không hết hạn. Không có `unblock`. `rollback` xóa registry cả khi flush lỗi. Xóa rule lỗi (kể cả lúc hết hạn) vẫn bỏ registry, rule treo mà không ai biết.
- **Không sửa, đúng theo SPEC §6 dòng "Chuyển trạng thái rule" và §9.1 ("lệnh lặp đẩy hạn ra"):** lệnh cùng loại lên target đang có rule vẫn thay rule và tính lại timeout. Chặn lệnh lặp là việc của shield (SC3, RC-302); enforcer không tự chặn, nếu không thì chế độ không shield không đo được tác dụng của shield.
- **Đã sửa:** thêm rule mới trước, xóa rule cũ sau (add lỗi thì giữ nguyên); `rate_limit` lên target đang block trả `no_op`; `block` lên `rate_limit` nâng cấp; `ttl<=0` bị từ chối; `unblock` /32 chỉ gỡ rule trong registry của enforcer, target không có rule thì `no_op`, không đụng rule không tag; không đọc được chain hoặc xóa lỗi thì trả lỗi và giữ registry; `rollback` lỗi thì giữ registry.
- **Đã làm (2026-12-27):** `isolate_web` (ID 21): drop mọi nguồn tới 10.10.2.10, chỉ nhận đúng IP web, có TTL, `unblock` và `rollback` gỡ được, `rate_limit`/`block_ip` lên IP web bị từ chối (tránh ghi đè rule isolate); adapter (`lab/enforcement_adapter.py`) gửi ID 21 thay vì ném `UnsupportedAction`. Shield vẫn DENY ID 21 (RC-101), nên chỉ chạy được khi không có shield.
- **Chưa làm:** khái niệm "slot" (rule `/24` hiện tách khỏi rule `/32` của cùng slot, nên "một rule mỗi slot" chưa được áp giữa `/24` và `/32`); chưa có registry bền (mất khi gateway restart).
- **Đã thử:** unit test với nft giả (`tests/test_enforcer.py`, 17 test); chạy thật trên gateway: block, lặp block, rate_limit lên block (`no_op`), unblock, unblock lần hai (`no_op`), ttl=0 (từ chối), rollback. Chưa thử lỗi nft thật (chỉ giả lập).

### 6.18 Rate-limit 150 pps chưa được nối (SPEC §6; đã sửa trên `thảo`)

- **Hiện trạng:** `config/experiment.yaml` chốt `rate_limit_pps: 150` nhưng lab dùng rate 5 (client, server, enforcer) và policies dùng 4-5.
- **Đã sửa:** `policies/policies.py` đọc `chosen.rate_limit_pps`, thiếu hoặc null thì lỗi. Gateway không có config nên enforcer và client không tự điền: `rate_limit` thiếu `rate` thì bị từ chối.
- **Hệ quả:** mức 150 yếu hơn nhiều so với 4-5; HTTP flood khoảng 2000 pps sẽ lọt nhiều hơn khi chạy `static_rules` và `ppo_mock`. Số liệu pilot cũ (rate 4-5) không so được với số mới.
- **Đã thử:** unit test (`tests/test_rate_limit.py`); gateway thật áp `limit rate over 150/second` (`nft list chain`).

### 6.19 Thiếu counter sau drop (SPEC §9; đã sửa trên `thảo`)

- **Hiện trạng:** chỉ có counter trước drop (chain `telemetry`, priority -10), nên không đo được mitigation.
- **Đã sửa** (`gateway/telemetry.py`): chain `post_drop` (priority 10, sau chain `forward`) với 16 counter `post_ip_<octet>_<tot|syn|http|scan>`, báo trong khóa `post_drop` của telemetry, tách khỏi observation. Runner ghi `*_post_{tot,http,scan}_pps` cho cả hai attacker.
- **Đã thử:** `nft -c` qua; trên lab thật khi chặn benign2, counter trước drop tăng 21 → 27 còn counter sau drop đứng ở 21. Mitigation HTTP flood vẫn cần đếm từ web access log (SPEC §4, §12). *Đổi: web đã ghi IP nguồn (Y10).*

### 6.20 Chưa sửa, đề xuất cho Minh hoặc nhóm quyết

- **Telemetry có cờ `ok` nhưng runner không dùng:** khi `nft`, `conntrack` hay `post_drop` đọc lỗi, collector trả lại giá trị cũ; runner và policy coi như mới, hàng CSV không đánh dấu. Đề xuất: ghi cờ `ok` thành cột và đánh dấu episode không hợp lệ khi nguồn hỏng kéo dài.
- **CSV chưa tách `proposal_id`, `final_id`, `executed_id` (SPEC §8):** runner ghi `final_action` là action đề xuất cho enforcer, không ghi kết quả thật của enforcer (`ok`, `no_op`, lỗi). Gateway trả `action` và `error` nhưng runner bỏ đi.
- **`gateway/server.py`:** *đã sửa (2026-12-27):* `/enforce` trả 400 có JSON khi `ttl`/`rate`/`burst` không phải số nguyên (chuỗi, float, bool, null), `action`/`target` không phải chuỗi hoặc thân không phải đối tượng JSON; trước đây `int()` ném lỗi ngoài `try`, kết nối đóng không có JSON. API vẫn `0.0.0.0:8000` không xác thực, nay lọc theo nguồn (`GATEWAY_API_ALLOW`, mặc định `127.0.0.0/8,::1/128,10.10.99.10/32,10.10.99.254/32`, nguồn khác 403, kể cả web_server); chưa xác thực.
- **`--shield`:** đã nối (`lab/runner.py --shield`, adapter `lab/enforcement_adapter.py`, mặc định chạy trong container `controller`); đã chạy thử trên lab Docker Desktop, chưa có PPO thật.

---

## 7. Sim và model 1 (cho TV3)

Người viết: Thảo (TV1), 2026-12-25 (trước là `note-tv3.md`), dành cho TV3 (hiệu chỉnh sim theo `config/experiment.yaml`, train PPO). Số liệu là thăm dò, chưa dùng làm số RQ (SPEC §14). Điểm lệch của sim và model 1 so với SPEC nằm ở O23–O27, Y18, Y19, Y22 (mục 3). Phần của Mạnh (đã làm, cấu hình và kết quả model 1, giả định simulator, việc còn lại, lệnh chạy lại) ở `docs/MANH_HANDOFF.md`, do Mạnh cập nhật; không chép lại ở đây.

### 7.1 Mitigation trong lab bị hở ở đâu, sim cần mô phỏng gì

Khi đo rate-limit trên lab với HTTP flood 200 luồng, mitigation chỉ đạt khoảng 0,72 ở rate 150 (theo SPEC §12). Phần lọt đến từ **cấu trúc thời gian của vòng điều khiển**, không từ mức rate. Hai đoạn hở lặp lại giống hệt ở cả 3 lượt đo, chỉ do policy thăm dò (`RateLimitProbePolicy`), không phải PPO, và không có shield:

| Đoạn hở | Phần lọt so với tải No-op | Nguyên nhân |
|---|---|---|
| Sau lệnh đầu (2 bước) | 0,080 / 0,079 / 0,080 | Rule chỉ lên sau khi policy thấy tấn công |
| Sau khi rule hết TTL (2 bước) | 0,058 / 0,059 / 0,057 | Rule tự hết hạn, policy chỉ đặt lại khi thấy pps cao lần nữa |

Diễn biến một episode (rate 150, TTL 30, lượt r1; số của attacker1, gói/s; "sau drop" là cột `attacker1_post_tot_pps`):

| Bước | Có rule? | Sau drop | Ghi chú |
|---|---|---|---|
| 0–1 | không | 0 | chưa tấn công |
| 2 | không | 1846 | tấn công bắt đầu, policy ra lệnh `rate_limit` |
| 3 | có | 651 | rule đã lên mà vẫn lọt |
| 4–8 | có | ≈150 | ổn định đúng bằng rate |
| 9 | hết hạn | 1229 | rule hết TTL, policy đặt lại |
| 10 | có | 650 | lọt như bước 3 |
| 11–15 | có | ≈150 | ổn định |

Với No-op, attacker1 giữ khoảng 1850–2090 pps suốt cửa sổ; tổng sau drop của cửa sổ tấn công, trung bình 3 lượt No-op, là 27329 gói/s cộng dồn qua các bước. Nguồn: `results/baseline/20261225_194049_rate_probe/episode_D_http_flood_200_rate_limit_probe_rl150_r{1,2,3}.csv`.

Sim cần có hai hiện tượng:

1. **Phản ứng chậm một chu kỳ.** Policy chỉ thấy tấn công sau khi hết bước đang đo, rồi mới ra lệnh. Bước thấy tấn công đầu tiên (bước 2) lọt hết. Hạ ngưỡng kích hoạt (200 pps) không rút ngắn được, vì policy đã ra lệnh ngay ở bước đầu thấy tấn công. Bước kế (3) vẫn lọt khoảng 650 pps dù rule đã lên.
2. **Rule tự hết hạn, không gia hạn.** Policy thăm dò không gửi lại lệnh khi rule còn sống (`probe_already_limited`). Rule hết TTL thì lại lọt thêm 2 bước. Với tấn công kéo dài, đoạn hở này lặp lại mỗi chu kỳ TTL.

Hai hiện tượng không đổi theo mức rate. TTL 60 so với TTL 30 chỉ hơn khoảng 0,013 (mitigation theo request 0,720 so với 0,707, n=3 mỗi mức; `results/baseline/20261225_211959_ttl_test/`), vì cửa sổ chỉ 14 bước nên đoạn hở thứ hai rơi sát cuối cửa sổ.

**Chưa giải thích được:**

- **Vì sao bước sau lệnh vẫn lọt ~650 pps.** Giả thuyết: counter của bước trước được đọc sớm trong lúc thu telemetry (bước flood chưa bị chặn có `collect_ms` khoảng 1,1–1,2s, các bước khác từ 38ms đến 208ms), nên phần delta của bước kế gồm cả đoạn trước khi rule lên. Phép tính thử cho 557 trong khi đo ra 651, chưa khớp. Cần đo thời điểm đọc counter mới kết luận. Nếu đúng thì đây là độ trễ của lab, không phải của policy.
- **Tải attacker tụt khi có rule.** Trước drop, attacker1 từ ~1900 xuống khoảng 625–790 pps (bước 4–8, 11–15). Giả thuyết attacker đóng vòng, chưa kiểm. Điều này ảnh hưởng đến việc sim nên coi tải tấn công là cố định hay phụ thuộc rule.

### 7.2 Điểm TV3 cần xem

1. **Gia hạn và SC3.** Enforcement thực thi đúng lệnh: lặp cùng loại thì thay rule và tính lại timeout từ lúc lệnh đến (SPEC §6). Muốn xóa khoảng hở thứ hai thì policy phải gia hạn trước khi hết TTL. Nhưng shield sẽ DENY lệnh lặp bằng SC3 (RC-302, SC3 tối đa 60s, #3 chưa chốt). PPO train **không có shield**, nên có thể học gia hạn tự do rồi gặp DENY khi đánh giá có shield. Cần xem reward (`rule`=0,1, `viol`=1, `prot`=10) có phạt đúng hay không.
2. **TTL là biến chính, không chỉ rate.** TTL quyết định khoảng hở thứ hai. Cần xem catalog hiện tại cho PPO chọn TTL hay cố định.
3. **Thời lượng tấn công chưa chốt.** SPEC §5 ghi episode 200 bước (1000s) nhưng không ghi tấn công chiếm đoạn nào. Các số trên đo ở cửa sổ ngắn (episode 24 bước, tấn công 70s do session đợt đo tự đặt trong `scripts/threshold_sweep.py`). Cửa sổ dài thì đoạn hở thứ hai lặp nhiều lần, nên kết luận về TTL sẽ thay đổi.
4. **Cái giá phía benign của rate-limit.** Áp rate_limit nhầm lên benign1 ở 50–500 pps không làm mất request hay tăng độ trễ đo được (15 mẫu, `benign_lost_share` từ −1,5% đến 4,9%; p95 4,25–5,36ms; benign1 bình thường ~14–16 pps). Chưa đo dưới 50 pps. Nguồn: `config/experiment.yaml`, mục `rate_limit_pps`.

### 7.3 Số đo liên quan và giới hạn

Mitigation theo SPEC §12 (đếm request attacker từ web access log, so với No-op cùng seed, n=3 mỗi mức):

| Rate (pps) | 50 | 100 | 150 | 300 | 500 |
|---|---|---|---|---|---|
| Theo request | 0,780 | 0,748 | 0,717 | 0,621 | 0,532 |

Nguồn: `results/baseline/20261225_194049_rate_probe/`. Mức rate càng thấp thì mitigation càng cao. Chưa có ngưỡng "đạt" chốt: 0,80 là giá trị tạm của session đợt đo, không có nguồn, và không mức nào đạt.

Giới hạn của số liệu lab ở 7.1 và 7.3:

- Chỉ có policy thăm dò (`RateLimitProbePolicy`), không phải PPO, chạy không qua shield (`--shield` hiện đã nối vào runner, nhưng các số ở đây đo bằng policy thăm dò không qua shield).
- Một máy (Docker Desktop trên WSL2, môi trường "A cũ" lúc đo; từ 2026-12-27 SPEC §4 ghi môi trường này, không còn là VM Linux riêng).
- Các số phân rã (0,080 và 0,058) chỉ tính cho attacker1, từ 3 lượt rate 150.
