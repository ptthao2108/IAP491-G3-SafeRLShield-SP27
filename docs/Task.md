# **KẾ HOẠCH TRIỂN KHAI SAFERL-SHIELD**

**Mục tiêu: Hoàn thành 75% vào ngày 31/12**

Bản kế hoạch giữ nguyên phân công TV1–TV4 và các quy tắc triển khai đã thống nhất, đồng thời điều chỉnh tiến độ để ưu tiên hoàn thành 60 episode test hợp lệ trước ngày 31/12.

Tất cả thời lượng chạy hiện tại đều là ước tính chưa đo thực tế.

**Cách đọc checklist (cập nhật 2026-12-27):**

* `- [x] ~~...~~` là **xong** (thấy code, test hoặc kết quả chạy); `- [ ]` là chưa xong hoặc mới một phần (phần đã có ghi ngay sau).
* Mục cha chỉ tích khi mọi mục con xong, tính theo đúng điều kiện ghi trong kế hoạch gốc. Việc thêm không có trong kế hoạch gốc (sửa lỗi, đưa code vào `thảo`...) nằm riêng ở mục "Việc thêm còn mở", không tính vào tích của mục cha.
* Nguồn: đọc code và test trên nhánh `thảo` (`2483eb1`, đã push), `git ls-tree` các nhánh `origin/*`, `docs/progress.md`. "Đã chạy" chỉ khi ghi rõ lệnh hoặc thư mục kết quả; còn lại là chỉ đọc.
* Số đo thời gian trong kế hoạch vẫn là ước tính.

## **1\. Định nghĩa mức hoàn thành 75% và các mốc**

### **Định nghĩa 75%**

Đạt 75% khi có đủ 60 episode test hợp lệ (P1–P4) từ ít nhất 1 model, đủ dữ liệu để trả lời:

* RQ1: Metric an toàn.  
* RQ2: SYN flood, HTTP flood và port scan ở mức mô tả.  
* RQ3: Availability, benign impact, latency và trade-off.

**Những nội dung chưa có ở mức 75%:**

* Đánh giá biến thiên giữa 3 model.  
* Kịch bản hai attacker (G2).

### **Các mốc chính**

- [x] ~~**Đo baseline** (25/12, 20:00): `config/experiment.yaml` có đủ trường (đủ trường, không còn `null`).~~
- [x] ~~**Model 1** (27/12, 20:00): Model được lưu, có log và checksum (`origin/mạnh` có `models/model1/`: `model.zip`, `train.log`, `SHA256SUMS`; `train_seed` 0, 300.000 timesteps, không shield, theo `meta.json`). Chưa vào `thảo` và chưa dùng làm baseline PPO, xem "Việc thêm còn mở".~~
- [ ] **Freeze** (29/12, 20:00): Tag `freeze-v1` (ít nhất 1 model). Chưa đến hạn.
  - [ ] Chưa có tag nào (`git tag` rỗng).
  - [ ] Script kiểm điều kiện freeze: đã có `scripts/check_freeze.py` (`minanh`, `6e3197f`); chạy trên `thảo` ngày 2026-12-29: 1/6 điều kiện bắt buộc không đạt (thiếu `scenarios/test.sha256`, việc C2 của TV4), còn cảnh báo 7 dòng TẠM trong config.
  - [x] Tài liệu tiêu chí loại episode: `docs/tieu-chi-loai-episode.md` (`minanh`, `6e3197f`); còn cần làm rõ "health probe lỗi" (lỗi hạ tầng probe khác request probe thất bại vì web quá tải) và ngày freeze trong header.
- [ ] **75%** (31/12, 18:00): **60 episode hợp lệ, có bảng RQ.** Chưa đến hạn; chưa có episode test hợp lệ nào.

### **Việc thêm còn mở (không có trong kế hoạch gốc)**

- [ ] Chốt giá trị TẠM và kế thừa trong `config/experiment.yaml` (`rate_limit_pps`, `rate_limit_ttl_s`, `attack_duration_s`, `mitigation_threshold`, `availability_threshold`, `latency_gate_threshold`; kế thừa chưa kiểm: `web_cpus`, `measure.*`) và chạy lại sweep 96 episode ở môi trường mới (`docs/progress.md`; chưa chạy, dry-run 2026-12-27: 96 episode, ước 3,7 giờ). Ngưỡng `static_rules` hiện là giá trị kế thừa chưa kiểm (scan 12, SYN 12 và 6, HTTP 25 pps hoặc 8 kết nối): bản nháp đo 2026-12-27 cho thấy nó rate_limit benign1 ngay bước 1 khi chưa có tấn công (`results/q3_check/`).
- [x] ~~Đưa `models/model1/` và sim `7f06b39` vào `thảo`.~~ Xong (2026-12-28, merge `origin/mạnh` `7f06b39`; sửa `sim/env.py:51` cho khoảng A mới; `pytest -q` 1047 passed với venv có `gymnasium`). Model1 nạp được vào lab qua `--policy ppo` (xem Cụm 3, TV1).
- [ ] Sửa lỗi sim và model 1 rồi train lại: sim không gia hạn rule theo SPEC §6, model suy biến (59% hành động là `unblock`, số của nhánh, chưa tái lập), lệch `latency_p95`, `terminated` thay vì `truncated` (`docs/review.md` O23, O24, O25, Y18).
- [x] ~~Cập nhật kỳ vọng hai ca `tests/test_policies_mock.py::test_mock_aggressive_22_id_moi_vi_pham_deu_bi_can_thiep` (`khong_co_active`, `registry_loi`): shield DENY nhiều hơn kỳ vọng fail-open cũ của `minanh`.~~ Xong: bản `minanh` `e7c54b9` đã sửa kỳ vọng và có trên `thảo`; `python -m pytest -q --ignore=tests/test_sim_env.py` 1040 passed, 0 failed (2026-12-28).
- [x] ~~Sửa hoặc bỏ `tests/test_checker_fixtures.py` (import `parse_ruleset`, API khác bản `thảo`).~~ Xong: bản `minanh` `e7c54b9` đã đổi sang `parse_rules` và có trên `thảo`; file này nằm trong 1040 passed (2026-12-28).
- [ ] Q4: cài rule unmanaged vào lab thật để có mẫu SC4 (đề xuất `docker exec` trong runner, chưa chốt) và token xác thực API gateway (đề xuất chưa làm; hiện chỉ lọc nguồn theo `GATEWAY_API_ALLOW`).
- [ ] Dựng thử `docs/quickstart.md` từ một bản clone sạch (chưa làm; các lệnh `lab_up.py` và pytest đã chạy trên máy TV1).
- [ ] Chạy 4 phương án với episode 200 bước (các lần chạy thử hiện chỉ 9-12 bước, mock PPO). Mới có: `static` có và không shield 300s tấn công (`results/duration_check/`) và `mock_aggressive` có shield 200 bước (`rc302_fix_check`, lấy mẫu RC-302; pilot, một seed, không phải số RQ); chưa đủ bốn phương án chính thức.
- [ ] Chốt SC3 ở ranh giới hết hạn với `minanh` và nhóm trước freeze (29/12, 20:00): `thảo` đã sửa shield (enforcer, adapter) và checker (`registry_meta`) theo #58, đã chạy `rc302_fix_check` (UER 0/200); SPEC chưa định nghĩa khoảng nghỉ bao lâu thì tính là hết hạn thật (§6 dòng 165, §9.1 dòng 264; `docs/review.md` O29, quyết định #58). Ngưỡng 1,5s chỉ để phân biệt cùng một lần hạn chế với lần mới, không giới hạn tổng thời gian bị chặn.
- [x] ~~`isolate_web` (ID 21): đã sửa đổi ngược về ID; chạy lại `mock_aggressive` trên lab: 22/22 lần DENY RC-101, executed 0 (`docs/review.md` Y23).~~

### **Việc thêm đã xong (2026-12-27, đã push `origin/thảo` đến `2483eb1`)**

- [x] ~~Gateway (G5): action `isolate_web` (ID 21, chỉ nhận IP web; chỉ thực thi khi không có shield), `/enforce` trả 400 khi sai kiểu, API lọc nguồn bằng `GATEWAY_API_ALLOW`; thử lab thật (`nft -c`, 403 từ attacker1 và web_server, 200 từ controller). `tests/test_enforcer.py` 31 test, `tests/test_gateway_server.py`, `tests/test_gateway_enforcement.py`.~~
- [x] ~~H (#52): health probe và `/metrics` của gateway đọc ở thread nền, dữ liệu web trễ tối đa một bước (`health_age_s`, `metrics_age_s`). `collect_ms` bước tấn công đầu 700 ms xuống 27-76 ms ở 4 lần chạy (`results/h_check/`, pilot một máy), thỉnh thoảng một bước vọt 84-110 ms chưa giải thích được.~~
- [x] ~~Q3: thử cho `static_rules` xử lý attacker thứ hai; đo lab 2 attacker (`results/q3_check/`) cho thấy bản cũ vẫn xử lý cả hai, bản mới rate_limit nhầm prober; đã hoàn lại bản cũ.~~
- [x] ~~`docs/quickstart.md`: dựng lab, chạy episode, chạy test; `README.md` trỏ về đó.~~

### **Cổng thời gian**

Từ thời điểm freeze 29/12, 20:00 đến 31/12, 18:00 còn 46 giờ.

* Để hoàn thành 60 episode: thời gian mỗi episode (bao gồm reset) không quá khoảng 46 phút.  
* Để hoàn thành 108 episode: thời gian mỗi episode không quá khoảng 25 phút.

Đây là phép tính dựa trên thời gian còn lại, không phải số liệu đo thực tế.

## **2\. Quy tắc áp dụng chung**

* `freeze-v1` đóng băng shield, checker, kịch bản, config và các model đã có tại thời điểm tạo tag. Sau đó chỉ được sửa tài liệu.  
* Model hoàn thành sau freeze (model 2, model 3\) phải có tag riêng (`freeze-v1-m2`, `freeze-v1-m3`) trước lần test đầu tiên của chính model đó. Shield, checker và config không được thay đổi giữa các tag. Nếu có thay đổi, phải chạy lại những test bị ảnh hưởng.  
* Tiêu chí loại episode phải được viết trước freeze. Chỉ loại khi checker không đọc được snapshot, health probe lỗi hoặc runner thoát bất thường. Episode bị loại phải chạy lại với cùng seed.  
* Mỗi bước phải lưu snapshot `nft` thô để khi sửa checker có thể chấm lại mà không phải chạy lại episode.  
* `test_private/` không được commit; chỉ TV4 giữ khóa.  
* Trước mỗi commit phải cập nhật `docs/progress.md`.

## **3\. Kế hoạch chi tiết theo 4 cụm**

### **Cụm 1 (24–25/12): Chuẩn bị nền tảng và đo baseline**

- [ ] **TV1:** Merge nhánh `minh` vào `dev` theo `docs/merge-guide.md`; kiểm tra `nft`, `NET_ADMIN`, `ip_forward`; chạy đo baseline và xuất `config/experiment.yaml`. **Deadline:** 25/12, 20:00.
  - [x] ~~Merge `minh` đã làm trên `thảo` (2026-12-24) và `dev` đã nhận `thảo` qua PR #2.~~
  - [x] ~~Kiểm `nft`, `NET_ADMIN`, `ip_forward`: `docs/progress.md` ghi xong phần đo (Docker Desktop WSL2, môi trường chốt 2026-12-27 là "A mới", #16; chưa kiểm trên Linux host).~~
  - [x] ~~Chạy đo baseline: log ở `results/baseline/`.~~
  - [x] ~~**Verify:** `python -m lab.runner --help` chạy thành công (đã chạy).~~
  - [ ] **Verify:** mỗi giá trị trong file đều có log đo. Giá trị TẠM và kế thừa chưa kiểm như ở mốc "Đo baseline".
- [x] ~~**TV2:** Hoàn thiện shield 3.2 (catalog 22, `SUB_MAP`, SC4, 9 reason code).~~
  - [x] ~~Catalog 22 ID, `SUB_MAP` về block /32 cùng slot, SC4 ba trạng thái.~~
  - [x] ~~**Verify:** Pytest pass cho SC1–SC4 và ID 13–21 (`tests/test_sc4_managed.py`, `tests/test_sc1_protected.py`); `python -m pytest -q` bỏ `tests/test_checker_fixtures.py` (venv có gymnasium): 933 passed, 2 failed (xem Cụm 2, TV2), chạy ngày 2026-12-27. Chạy trên `MockEnforcement` và fixture, chưa kiểm với nft thật.~~
  - Ghi chú: SPEC hiện có 10 reason code (thêm RC-302, #27), kế hoạch ghi 9.
- [x] ~~**TV3:** Xây dựng `contract/observation.py` (18 chiều) và khung simulator Gymnasium.~~
  - [x] ~~`contract/observation.py` (18 chiều) có trên `thảo`.~~
  - [x] ~~**Verify:** `build_obs` trả về `(18,)`: `tests/test_observation.py` và `tests/test_telemetry_adapter.py` 20 passed (đã chạy).~~
  - [x] ~~Khung simulator: `thảo` có bản scaffold từ `origin/mạnh` `81459db` (`sim/env.py`, `Discrete(22)`, merge `775906e`).~~
  - [x] ~~**Verify:** simulator chạy được `reset()` và `step()`: đã chạy trong venv tạm có `gymnasium` 1.4.0 (obs `(18,)`, `tests/test_sim_env.py` 5 passed cùng `tests/test_observation.py`). Python hệ thống của máy chưa có `gymnasium` và `requirements.txt` cũng chưa ghi nó, nên `python -m pytest -q` vẫn lỗi thu thập ở file này.~~
- [ ] **TV4:** Xây dựng `scripts/baseline.py` (24/12), generator 7 kịch bản theo seed và định dạng file kết quả.
  - [x] ~~`scripts/baseline.py` có và đã chạy trên lab (`results/baseline/`).~~
  - [ ] Generator 7 kịch bản theo seed: chưa thấy (scenario-runner nhóm 2-5 chưa viết, `docs/progress.md`). Đã có seed cho phần ngẫu nhiên của traffic (`lab.runner --scenario-seed`).
  - *Chốt tạm 2026-12-29 (#59, chờ TV4 đối chiếu):* `scenario_seed` phải đổi IP attacker (seed chẵn `attacker1`, lẻ `attacker2` cho kịch bản một attacker); lịch cố định (#57), cường độ cố định (#37). Hiện `--scenario-seed` chỉ đặt hạt `random`, không đổi kịch bản (pilot 2026-12-29: ba seed cho kết quả giống hệt). Nhóm 2–5 chưa có quy tắc theo seed, TV4 quyết khi viết generator; chưa cài vào code.
  - [ ] Định dạng file kết quả: chưa thấy file mô tả riêng trong `docs/`.
  - [ ] **Verify:** Sinh được kịch bản theo seed; định dạng kết quả được ghi vào `docs/`.

**Báo cáo và deliverables cuối cụm:**

- [x] ~~`experiment.yaml` (đủ trường; giá trị TẠM xem "Việc thêm còn mở").~~
- [x] ~~Shield vượt qua kiểm thử.~~
- [x] ~~Khung simulator (scaffold `81459db`, `reset()` và `step()` chạy được).~~
- [x] ~~Định dạng log kết quả: decision log theo SPEC §8, `logger/log_schema.py` (có nhóm trường tái lập); snapshot và summary mô tả ở `docs/design-system.md` mục 3.~~

**Dự phòng:** Nếu `baseline.py` chưa hoàn thành kịp, TV1 sử dụng `./run_baseline.sh` trên nhánh `minh`.

### **Cụm 2 (26–27/12): Training model 1, checker và bộ test**

- [x] ~~**TV3:** Hiệu chỉnh simulator theo `experiment.yaml`; train model 1 (seed 0–9.999, không có shield). **Deadline:** 27/12, 20:00.~~
  - [x] ~~Hiệu chỉnh sim theo `config/experiment.yaml` và train model 1 ở `origin/mạnh`.~~
  - [x] ~~**Verify:** Model 1 được lưu kèm log training và checksum (xem mốc "Model 1").~~
  - Lưu ý: sim có lỗi và model suy biến (đã vào `thảo` 2026-12-28), chưa tái tạo số nào (xem "Việc thêm còn mở").
- [x] ~~**TV1:** Xây dựng checker độc lập (parser nft riêng, không import `shield/`, `lab/`, `gateway/`); runner chạy 4 phương án và lưu snapshot thô.~~
  - [x] ~~Checker độc lập có (`checker/nft_reader.py`, `ruleset_check.py`, `rule_age.py`, `episode_check.py`); `grep` import `shield`, `lab`, `gateway` trong `checker/` rỗng (đã chạy).~~
  - [x] ~~**Verify:** Test quét import thành công: `tests/test_rq1_metrics.py`, `tests/test_ruleset_check.py`, `tests/test_sc3_rule_age.py` pass.~~
  - [x] ~~Runner ghi snapshot thô `snapshots_<tag>.jsonl` mỗi bước.~~
  - [x] ~~Runner chạy 4 phương án: `--policy no_defense`, `static_rules`, `ppo_mock` không và có `--shield` (`tests/test_runner_shield.py`, gateway giả).~~
  - [x] ~~**Verify:** chạy thử 1 episode tại lab cho cả 4 phương án, có snapshot và `checker` trong summary (đã chạy, ngắn): No-op `results/g6_check/summary_g6_diag.json` (9 bước), static không và có shield `results/g6_check/summary_g6_noshield.json`, `summary_g6_shield.json` (10 bước), PPO mock `port_scan` không và có shield `results/checker_check/` (12 bước). Chưa chấm episode nào của thí nghiệm chính.~~
- [x] ~~**TV2:** Xây dựng `policies/` gồm No-op và Static (ID 0–12), mock aggressive; stress SC4; viết tay fixture ruleset cho checker.~~
  - [x] ~~`policies/` có `noop`, `static` (ID 0-12), `mock_aggressive`, `stress_sc4`.~~
  - [x] ~~Fixture ruleset: `tests/fixtures/nft/` (viết tay) và `tests/fixtures/nft_real/` (ruleset chụp từ gateway lab, kỳ vọng viết tay).~~
  - [x] ~~**Verify:** Mọi vi phạm của mock đều bị shield phát hiện hoặc được liệt kê: `tests/test_policies_mock.py` pass ở 4 trong 6 nhãn (cập nhật 2026-12-28: cả 6 nhãn pass sau khi bản `minanh` `e7c54b9` có trên `thảo`; ghi chú dưới là tình trạng lúc tích). Ở hai nhãn còn lại (`khong_co_active`, `registry_loi`) mọi ID vi phạm vẫn DENY hoặc SUBSTITUTE (các assert này nằm trước dòng fail); chỗ fail là tập ID được ALLOW: shield DENY nhiều hơn kỳ vọng fail-open cũ (fail-closed khi không kiểm được lệnh lặp, #47): `khong_co_active` chỉ ALLOW ID 3, 6, 9, 12, `registry_loi` không ALLOW ID nào. Test cần cập nhật kỳ vọng (xem "Việc thêm còn mở").~~
  - [x] ~~**Verify:** checker cho kết quả chính xác trên fixture: `tests/test_checker_real_fixtures.py` (10 test, ruleset thật; SC3 65s vi phạm, 60s đúng hạn, block và rate_limit tính riêng, `/24` phủ cả 4 slot) pass.~~
- [ ] **TV4:** Chuẩn bị bộ test (seed 30.000+) trong `test_private/`, mã hóa và commit hash vào `scenarios/test.sha256` chậm nhất 27/12; review chéo checker.
  - [ ] Bộ test seed 30.000+: không đọc `test_private/` (theo quy ước), chưa kiểm.
  - [ ] Hash `scenarios/test.sha256`: không có trên `thảo` hay `origin/dev`, `origin/mạnh`, `origin/minanh`, `origin/minh` (`git ls-tree`).
  - [ ] Review chéo checker: chưa thấy ghi nhận.
  - [x] ~~**Verify:** `test_private/` không bị Git track (`.gitignore` có `test_private/`; `git ls-files test_private` rỗng).~~
  - [ ] **Verify:** Hash có trong Git.

**Báo cáo và deliverables cuối cụm:**

- [ ] Model 1 (đã vào `thảo` 2026-12-28, nạp được vào lab qua `--policy ppo`; đã chạy pilot 2026-12-29, `results/ppo_pilot/`, 6 episode; chỉ kiểm đường ống vì model suy biến, O24).
- [ ] Checker và fixture.
- [ ] Hash bộ test.

### **Cụm 3 (28–29/12): Pilot và freeze**

Đang trong hạn (freeze `freeze-v1` 29/12, 20:00). TV1 xong phần pilot (2026-12-29); TV2, TV3, TV4 chưa xong.

- [ ] **TV1:** Chạy pilot bằng model 1, seed 20.000–20.099, với số lượng episode giới hạn. Phần kiểm đường ống xong (2026-12-29); còn mục con chờ TV3 bên dưới nên chưa tích.
  - [x] ~~**Verify:** `off` và `on` chạy hoàn tất; checker đọc được snapshot; có số đo sơ bộ thời gian một episode.~~ Xong (pilot, `model1`, `http_flood` 200 luồng, 200 bước, cắm sạc; `results/ppo_pilot/`): seed 20000, 20001, 20002 × `off`/`on`, 6 episode đều exit 0, 201 snapshot mỗi episode, khóa `checker` có trong summary; thời gian cả lệnh 1018–1019 s, tức khoảng 17,0 phút, gồm reset 6,1–6,2 s. Ba seed cho quyết định giống hệt nhau vì `scenario_seed` trong lab chỉ đặt hạt cho `random` của `attack_runner` và `locustfile`, không đổi lịch tấn công, IP attacker hay cường độ (lệch SPEC §11, xem `docs/progress.md` 2026-12-29 và #59); chạy thêm seed 20003–20099 theo cách này không thêm thông tin, nên chưa chạy.
  - [x] ~~**Cổng quyết định:** Nếu vượt 46 phút/episode, 60 episode không thể hoàn thành trong thời gian còn lại. Phải báo thầy ngay.~~ Chưa vượt: 17,0 phút so với 46 phút (6 episode PPO và 9 episode No-op, tất cả 1017–1019 s; dao động giữa các lần rất nhỏ vì bước dài cố định 5 s).
  - [x] ~~Nạp model PPO vào lab: `--policy ppo --model models/model1/policy.npz` (2026-12-28). `scripts/export_ppo_npz.py` xuất `model.zip` ra `.npz`, `lab/ppo_policy.py` forward bằng numpy trong container `controller` (không cần torch; kiểm numpy khớp SB3 trên 300 observation golden, 500 observation ngẫu nhiên và trong container thật; `docker-compose.yml` mount thêm `./models` chỉ đọc vào `controller`). `pytest -q` 1100 passed. Đã chạy một episode `off` và một `on` trên lab thật (xem Verify bên dưới).~~
  - [x] ~~No-op 3 lần mỗi seed (mẫu số mitigation, SPEC §11).~~ Xong cho seed 20000–20002 (`results/noop_pilot/`, 9 episode exit 0): request từ attacker1 83.988–87.747 (độ lệch chuẩn 1,34%). Mitigation tính thử PPO `off` 0,983–0,984, `on` 0,910–0,912; gate HTTP flood chưa chốt nên chỉ là số tham khảo của pilot.
  - [ ] **Chờ TV3:** train lại model 1 trên sim đã hiệu chỉnh lại theo số đo A mới (O23, O24, O27; kịch bản sim khớp #57 và #59), rồi chạy lại pilot `off`/`on` với model mới và No-op cùng seed để đóng pilot. Bản pilot hiện có (`results/ppo_pilot/`, `results/noop_pilot/`, model1 cũ suy biến) chỉ kiểm đường ống, không dùng làm số báo cáo. Chạy lại cần #59 cài vào code trước (hiện `scenario_seed` chưa đổi kịch bản); thời gian ước tính 17 phút mỗi episode.
  - Ghi chú: thời gian một episode 200 bước đã đo (1017–1019 s, 15 episode); tổng 108 episode ≈ 30,5 giờ ở SPEC §11 vẫn là phép tính, chưa chạy đủ.
- [ ] **TV2:** Viết tiêu chí loại episode; chạy script kiểm tra điều kiện freeze (model, config, shield và checker đã commit; hash bộ test có từ trước); tạo tag `freeze-v1` lúc 29/12, 20:00.
  - [x] Tiêu chí loại episode: `docs/tieu-chi-loai-episode.md`.
  - [ ] Script kiểm tra điều kiện freeze: có `scripts/check_freeze.py` nhưng chưa chạy đạt (thiếu `scenarios/test.sha256`); phạm vi kiểm khác `docs/newtask.md` mục 4, chưa kiểm hash held-out.
  - [ ] **Verify:** Script xác nhận đạt; tag tồn tại (chưa có tag).
- [ ] **TV3:** Tiếp tục train model 2 và model 3 nối tiếp nhau; soạn flowchart pipeline bằng Mermaid trong `docs/pipeline.md`.
  - [ ] Model 2 và model 3: chưa có.
  - [x] ~~`docs/pipeline.md` đã có (184 dòng, 5 khối Mermaid).~~
  - [ ] **Verify:** Mỗi model có log training và checksum; flowchart khớp SPEC §3 và §4.0 (chưa đối chiếu).
- [ ] **TV4:** Xác minh hash `test.sha256`; xây dựng dashboard đọc `results/` (chỉ dữ liệu pilot, không đọc `test_private/`).
  - [ ] Xác minh hash: chưa có hash để xác minh (xem Cụm 2, TV4).
  - [ ] Dashboard: chưa thấy trong repo (SPEC dòng 410 chỉ nêu là tùy chọn).
  - [ ] **Verify:** Hash khớp Git; dashboard hiển thị được dữ liệu pilot.

**Báo cáo và deliverables cuối cụm:**

- [ ] Tag `freeze-v1`.
- [ ] Kết quả pilot.
- [ ] Số đo thời gian sơ bộ.

**Điểm quyết định 29/12, 20:00:** Nếu chưa có model 1 thì không tạo tag freeze, đồng nghĩa mất khoảng thời gian dự phòng. Phải báo thầy.

### **Cụm 4 (30–31/12): Chạy test và báo cáo thầy**

Chưa đến hạn; chưa chạy episode test nào. Điều kiện cần trước: model 1 dùng được (O23, O24), hash bộ test, tag `freeze-v1`.

- [ ] **TV1:** Chạy ngay sau freeze theo thứ tự:
  - [ ] P1: No-op, off, on trên G1, G4, G5 và benign-only.
  - [ ] P2: Static.
  - [ ] P3: G3.
  - [ ] P4: G1 với HTTP flood và port scan.
  - Tổng cộng 60 episode, ước tính khoảng 17,7 giờ, hoàn thành khoảng 30/12, 14:00. Tiếp theo chạy P5 (G2), rồi P6 và P7 khi model 2 và 3 có tag riêng.
  - [ ] **Verify:** Mỗi episode có decision log, snapshot thô, checker chạy được và vượt qua gate.
- [ ] **TV3:** Tính metric an toàn (RQ1) theo các lô episode đã hoàn thành.
  - [ ] **Verify:** SC4 ghi "chưa quan sát" nếu PPO không gặp rule unmanaged; không trộn số mock aggressive vào số PPO. Gắn tag riêng cho model 2 và model 3 khi hoàn thành.
- [ ] **TV2:** Phân tích DENY/SUBSTITUTE mức 1\.
  - [ ] **Verify:** Có bảng số lần DENY, SUBSTITUTE và mitigation theo ba nhóm bước; không đưa ra kết luận nhân quả (theo SPEC §12.1). Theo dõi tỷ lệ episode bị loại.
- [ ] **TV4:** Tính metric hiệu năng (RQ2, RQ3) và hoàn thiện dashboard.
  - [ ] **Verify:** Có bảng availability, benign impact và latency; ghi rõ n=3 chỉ mang ý nghĩa mô tả.

**Báo cáo và deliverables cuối cụm:**

Báo cáo thầy ngày 31/12, 18:00, cần nêu rõ:

- [ ] RQ nào đã có dữ liệu.
- [ ] RQ nào còn thiếu.
- [ ] Phần nào chưa chạy.
- [ ] P1–P4 đã hoàn thành hay chưa.

Mục tiêu đạt 75% chỉ được xác nhận khi có đủ 60 episode hợp lệ và bảng RQ tương ứng.

## **4\. Phương án cắt giảm nếu thiếu thời gian**

Nếu không đủ thời gian chạy toàn bộ hàng đợi, cắt từ cuối lên theo thứ tự:

1. P7.  
2. P6.  
3. P5.

**Không cắt P1–P4**, vì đây là phần bắt buộc để đạt mục tiêu 75%.

Nếu P4 chưa hoàn thành:

* Không xác nhận đạt 75%.  
* RQ2 chưa đủ dữ liệu cho cả ba loại tấn công.  
* Ghi rõ phần còn thiếu trong báo cáo thầy.

Nếu gate port scan hoặc HTTP flood không đạt, không được hạ ngưỡng để đạt kết quả mong muốn. Phải báo thầy kèm số đo baseline.

## **5\. Các rủi ro cần báo trước**

1. **Không có pilot diễn tập đầy đủ:** Thời gian một episode chỉ được ước tính sơ bộ trước freeze. Nếu lỗi tích hợp xuất hiện trong lúc test, nhóm có thể phải chạy lại hoặc cắt các P-tier cuối.  
2. **Không có bộ test dự phòng:** Nếu phát hiện lỗi shield, model hoặc config sau khi đã xem kết quả test, bộ test hiện tại có thể không còn hợp lệ. Khi đó, ngày 31/12 không còn đủ thời gian để tạo bộ test mới và chạy lại toàn bộ.  
3. **Rủi ro simulator:** Repo hiện chưa có simulator. Nếu trước 26/12 vẫn chưa chạy được, model 1 sẽ bị trễ, kéo theo freeze trễ và mục tiêu 75% có nguy cơ không đạt. Cần báo thầy sớm thay vì cố chạy cho kịp.  
   *Cập nhật 2026-12-27:* sim đã có ở `origin/mạnh` (`sim/env.py`, `models/model1/`) nhưng `thảo` mới có bản scaffold `81459db` (`sim/env.py`); bản `7f06b39` và model1 chưa vào `thảo`, và còn lệch SPEC (`docs/review.md` O23–O25, Y18).
4. **Rủi ro môi trường lab:** Máy lab phải chạy liên tục khoảng 18 giờ sau freeze. Máy Windows có thể cần Docker Desktop hoặc VM Linux; khả năng tương thích với `nft` hiện chưa được kiểm chứng.  
   *Cập nhật 2026-12-27:* đã chạy nhiều episode ngắn trên Docker Desktop (WSL2) với nft thật; chưa kiểm trên Linux host, chưa chạy liên tục nhiều giờ (sweep 96 episode ước 3,7 giờ chưa chạy). Máy phải cắm sạc và tắt chế độ ngủ (hiện ngủ sau 30 phút khi cắm sạc).

## **6\. Lưu ý triển khai**

Bản kế hoạch này chưa tạo hoặc chỉnh sửa bất kỳ file nào trong repository.

Sau khi thống nhất kế hoạch:

* Copy nội dung vào thư mục `docs/`.  
* Cập nhật `docs/progress.md`.  
* Kiểm tra trạng thái Git trước khi commit.  
* Đảm bảo không commit nội dung `test_private/`.
