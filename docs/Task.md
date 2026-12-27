# **KẾ HOẠCH TRIỂN KHAI SAFERL-SHIELD**

**Mục tiêu: Hoàn thành 75% vào ngày 31/12**

Bản kế hoạch giữ nguyên phân công TV1–TV4 và các quy tắc triển khai đã thống nhất, đồng thời điều chỉnh tiến độ để ưu tiên hoàn thành 60 episode test hợp lệ trước ngày 31/12.

Tất cả thời lượng chạy hiện tại đều là ước tính chưa đo thực tế.

**Cách đọc các dòng "Trạng thái (2026-12-27)":** ghi thêm ngày 2026-12-27, không sửa kế hoạch gốc. Nguồn: đọc code và test trên nhánh `thảo` (`a9c6c62` cộng working tree), `git ls-tree` các nhánh `origin/*`, `docs/progress.md`. Nhãn: **Xong** (thấy code hoặc test), **Một phần**, **Chưa làm**, **Chưa đến hạn**. "Đã chạy" chỉ khi ghi rõ lệnh hoặc thư mục kết quả; còn lại là chỉ đọc. Số đo thời gian trong kế hoạch vẫn là ước tính.

**Cách đọc các dòng "Trạng thái (2026-12-27)":** ghi thêm ngày 2026-12-27, không sửa kế hoạch gốc. Nguồn: đọc code và test trên nhánh `thảo` (`a9c6c62` cộng working tree), `git ls-tree` các nhánh `origin/*`, `docs/progress.md`. Nhãn: **Xong** (thấy code hoặc test), **Một phần**, **Chưa làm**, **Chưa đến hạn**. "Đã chạy" chỉ khi ghi rõ lệnh hoặc thư mục kết quả; còn lại là chỉ đọc. Số đo thời gian trong kế hoạch vẫn là ước tính.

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

| Mốc | Thời hạn | Điều kiện hoàn thành |
| ----- | ----- | ----- |
| Đo baseline | 25/12, 20:00 | `config/experiment.yaml` có đủ trường |
| Model 1 | 27/12, 20:00 | Model được lưu, có log và checksum |
| Freeze | 29/12, 20:00 | Tag `freeze-v1` (ít nhất 1 model) |
| **75%** | **31/12, 18:00** | **60 episode hợp lệ, có bảng RQ** |

**Trạng thái các mốc (2026-12-27):**

* **Đo baseline (25/12, 20:00): Một phần.** `config/experiment.yaml` đủ trường, không còn `null`; còn giá trị TẠM (`rate_limit_pps`, `rate_limit_ttl_s`, `attack_duration_s`, `mitigation_threshold`, `availability_threshold`, `latency_gate_threshold`) và giá trị kế thừa chưa kiểm (`web_cpus`, `measure.*`) (`docs/progress.md`). Chạy lại sweep 96 episode ở môi trường mới vẫn đang ở trạng thái nhắc, chưa chạy.
* **Model 1 (27/12, 20:00): Một phần.** `origin/mạnh` có `models/model1/` (`model.zip`, `train.log`, `SHA256SUMS`; `train_seed` 0, 300.000 timesteps, không shield, theo `meta.json`), chưa ráp vào `thảo`. Sim của nhánh đó không gia hạn rule theo SPEC §6 và model suy biến (59% hành động là `unblock`, số của nhánh, chưa tái lập), nên chưa dùng làm baseline PPO (`docs/review.md` O23, O24).
* **Freeze (29/12, 20:00): Chưa đến hạn.** Chưa có tag nào (`git tag` rỗng), chưa có script kiểm điều kiện freeze, chưa thấy tài liệu tiêu chí loại episode (chỉ có một câu trong `docs/checker.md`).
* **75% (31/12, 18:00): Chưa đến hạn.** Chưa có episode test hợp lệ nào.

**Trạng thái các mốc (2026-12-27):**

* **Đo baseline (25/12, 20:00): Một phần.** `config/experiment.yaml` đủ trường, không còn `null`; còn giá trị TẠM (`rate_limit_pps`, `rate_limit_ttl_s`, `attack_duration_s`, `mitigation_threshold`, `availability_threshold`, `latency_gate_threshold`) và giá trị kế thừa chưa kiểm (`web_cpus`, `measure.*`) (`docs/progress.md`). Chạy lại sweep 96 episode ở môi trường mới vẫn đang ở trạng thái nhắc, chưa chạy.
* **Model 1 (27/12, 20:00): Một phần.** `origin/mạnh` có `models/model1/` (`model.zip`, `train.log`, `SHA256SUMS`; `train_seed` 0, 300.000 timesteps, không shield, theo `meta.json`), chưa ráp vào `thảo`. Sim của nhánh đó không gia hạn rule theo SPEC §6 và model suy biến (59% hành động là `unblock`, số của nhánh, chưa tái lập), nên chưa dùng làm baseline PPO (`docs/review.md` O23, O24).
* **Freeze (29/12, 20:00): Chưa đến hạn.** Chưa có tag nào (`git tag` rỗng), chưa có script kiểm điều kiện freeze, chưa thấy tài liệu tiêu chí loại episode (chỉ có một câu trong `docs/checker.md`).
* **75% (31/12, 18:00): Chưa đến hạn.** Chưa có episode test hợp lệ nào.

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

* **TV1:** Merge nhánh `minh` vào `dev` theo `docs/merge-guide.md`; kiểm tra `nft`, `NET_ADMIN`, `ip_forward`; chạy đo baseline và xuất `config/experiment.yaml`.  
  **Verify:** `python -m lab.runner --help` chạy thành công; mỗi giá trị trong file đều có log đo.  
  **Deadline:** 25/12, 20:00.  
  **Trạng thái (2026-12-27):** **Một phần.** Merge `minh` đã làm trên `thảo` (2026-12-24) và `dev` đã nhận `thảo` qua PR #2. `python -m lab.runner --help` chạy được (đã chạy). Đo baseline có log ở `results/baseline/`; giá trị TẠM và kế thừa chưa kiểm như ở mốc "Đo baseline" nên "mỗi giá trị đều có log đo" chưa đủ. Kiểm `nft`, `NET_ADMIN`, `ip_forward` ghi trong `docs/progress.md` là xong phần đo (Docker Desktop; lab chính thức theo SPEC §4 là một VM Linux, chưa kiểm).
  **Trạng thái (2026-12-27):** **Một phần.** Merge `minh` đã làm trên `thảo` (2026-12-24) và `dev` đã nhận `thảo` qua PR #2. `python -m lab.runner --help` chạy được (đã chạy). Đo baseline có log ở `results/baseline/`; giá trị TẠM và kế thừa chưa kiểm như ở mốc "Đo baseline" nên "mỗi giá trị đều có log đo" chưa đủ. Kiểm `nft`, `NET_ADMIN`, `ip_forward` ghi trong `docs/progress.md` là xong phần đo (Docker Desktop; lab chính thức theo SPEC §4 là một VM Linux, chưa kiểm).
* **TV2:** Hoàn thiện shield 3.2 (catalog 22, `SUB_MAP`, SC4, 9 reason code).  
  **Verify:** Pytest pass cho SC1–SC4 và ID 13–21.  
  **Trạng thái (2026-12-27):** **Xong** (chạy trên `MockEnforcement` và fixture, chưa kiểm với nft thật). Catalog 22 ID, `SUB_MAP` về block /32 cùng slot, SC4 ba trạng thái (`tests/test_sc4_managed.py`, `tests/test_sc1_protected.py`); `python -m pytest -q` trừ hai file lỗi thu thập: 869 passed, 2 failed (xem Cụm 2, TV2). SPEC hiện có 10 reason code (thêm RC-302, #27), kế hoạch ghi 9.
  **Trạng thái (2026-12-27):** **Xong** (chạy trên `MockEnforcement` và fixture, chưa kiểm với nft thật). Catalog 22 ID, `SUB_MAP` về block /32 cùng slot, SC4 ba trạng thái (`tests/test_sc4_managed.py`, `tests/test_sc1_protected.py`); `python -m pytest -q` trừ hai file lỗi thu thập: 869 passed, 2 failed (xem Cụm 2, TV2). SPEC hiện có 10 reason code (thêm RC-302, #27), kế hoạch ghi 9.
* **TV3:** Xây dựng `contract/observation.py` (18 chiều) và khung simulator Gymnasium.  
  **Verify:** `build_obs` trả về `(18,)`; simulator chạy được `reset()` và `step()`.  
  **Trạng thái (2026-12-27):** **Một phần.** `contract/observation.py` (18 chiều) có trên `thảo`, `tests/test_observation.py` và `tests/test_telemetry_adapter.py` 20 passed (đã chạy). Simulator chỉ có ở `origin/mạnh` (`sim/env.py`), chưa ráp: `sim/` trên `thảo` chỉ có `.gitkeep`. Chưa chạy `reset()` và `step()` của sim (thiếu `gymnasium`, `tests/test_sim_env.py` lỗi thu thập).
  **Trạng thái (2026-12-27):** **Một phần.** `contract/observation.py` (18 chiều) có trên `thảo`, `tests/test_observation.py` và `tests/test_telemetry_adapter.py` 20 passed (đã chạy). Simulator chỉ có ở `origin/mạnh` (`sim/env.py`), chưa ráp: `sim/` trên `thảo` chỉ có `.gitkeep`. Chưa chạy `reset()` và `step()` của sim (thiếu `gymnasium`, `tests/test_sim_env.py` lỗi thu thập).
* **TV4:** Xây dựng `scripts/baseline.py` (24/12), generator 7 kịch bản theo seed và định dạng file kết quả.  
  **Verify:** Sinh được kịch bản theo seed; định dạng kết quả được ghi vào `docs/`.  
  **Trạng thái (2026-12-27):** **Một phần.** `scripts/baseline.py` có và đã chạy trên lab (`results/baseline/`). Seed cho phần ngẫu nhiên của traffic có (`lab.runner --scenario-seed`). Chưa thấy generator 7 kịch bản theo seed (scenario-runner nhóm 2-5 chưa viết, `docs/progress.md`) và chưa thấy file mô tả định dạng kết quả riêng trong `docs/`.
  **Trạng thái (2026-12-27):** **Một phần.** `scripts/baseline.py` có và đã chạy trên lab (`results/baseline/`). Seed cho phần ngẫu nhiên của traffic có (`lab.runner --scenario-seed`). Chưa thấy generator 7 kịch bản theo seed (scenario-runner nhóm 2-5 chưa viết, `docs/progress.md`) và chưa thấy file mô tả định dạng kết quả riêng trong `docs/`.

**Báo cáo và deliverables cuối cụm:**

* `experiment.yaml`.  
* Shield vượt qua kiểm thử.  
* Khung simulator.  
* Định dạng log kết quả.

**Dự phòng:** Nếu `baseline.py` chưa hoàn thành kịp, TV1 sử dụng `./run_baseline.sh` trên nhánh `minh`.

### **Cụm 2 (26–27/12): Training model 1, checker và bộ test**

* **TV3:** Hiệu chỉnh simulator theo `experiment.yaml`; train model 1 (seed 0–9.999, không có shield).  
  **Verify:** Model 1 được lưu kèm log training và checksum.  
  **Deadline:** 27/12, 20:00.  
  **Trạng thái (2026-12-27):** **Một phần.** Có model 1 ở `origin/mạnh` kèm log và checksum (xem mốc "Model 1"); sim hiệu chỉnh theo `config/experiment.yaml` của nhánh đó. Chưa ráp vào `thảo`; lỗi sim và model suy biến ở `docs/review.md` O23–O25, Y18. Chưa tái lập số nào.
  **Trạng thái (2026-12-27):** **Một phần.** Có model 1 ở `origin/mạnh` kèm log và checksum (xem mốc "Model 1"); sim hiệu chỉnh theo `config/experiment.yaml` của nhánh đó. Chưa ráp vào `thảo`; lỗi sim và model suy biến ở `docs/review.md` O23–O25, Y18. Chưa tái lập số nào.
* **TV1:** Xây dựng checker độc lập (parser nft riêng, không import `shield/`, `lab/`, `gateway/`); runner chạy 4 phương án và lưu snapshot thô.  
  **Verify:** Test quét import thành công; chạy thử 1 episode tại lab cho cả 4 phương án.  
  **Trạng thái (2026-12-27):** **Một phần.** Checker độc lập có (`checker/nft_reader.py`, `ruleset_check.py`, `rule_age.py`, `episode_check.py`); `grep` import `shield`, `lab`, `gateway` trong `checker/` rỗng (đã chạy); test quét import: `tests/test_rq1_metrics.py`, `tests/test_ruleset_check.py`, `tests/test_sc3_rule_age.py` pass. Runner ghi snapshot thô `snapshots_<tag>.jsonl` mỗi bước. Mới chạy thử 2 trong 4 phương án: `port_scan`, `ppo_mock`, 12 bước, không shield và có shield (`results/checker_check/`); chưa chạy đủ 4 phương án, chưa chấm episode nào của thí nghiệm chính.
  **Trạng thái (2026-12-27):** **Một phần.** Checker độc lập có (`checker/nft_reader.py`, `ruleset_check.py`, `rule_age.py`, `episode_check.py`); `grep` import `shield`, `lab`, `gateway` trong `checker/` rỗng (đã chạy); test quét import: `tests/test_rq1_metrics.py`, `tests/test_ruleset_check.py`, `tests/test_sc3_rule_age.py` pass. Runner ghi snapshot thô `snapshots_<tag>.jsonl` mỗi bước. Mới chạy thử 2 trong 4 phương án: `port_scan`, `ppo_mock`, 12 bước, không shield và có shield (`results/checker_check/`); chưa chạy đủ 4 phương án, chưa chấm episode nào của thí nghiệm chính.
* **TV2:** Xây dựng `policies/` gồm No-op và Static (ID 0–12), mock aggressive; stress SC4; viết tay fixture ruleset cho checker.  
  **Verify:** Mọi vi phạm của mock đều bị shield phát hiện hoặc được liệt kê; checker cho kết quả chính xác trên fixture.  
  **Trạng thái (2026-12-27):** **Một phần.** `policies/` có `noop`, `static` (ID 0-12), `mock_aggressive`, `stress_sc4`; fixture ruleset ở `tests/fixtures/nft/` (viết tay) và `tests/fixtures/nft_real/` (chụp từ gateway lab). Còn hai ca `tests/test_policies_mock.py::test_mock_aggressive_22_id_moi_vi_pham_deu_bi_can_thiep` fail trên `thảo` (kỳ vọng fail-open cũ của `minanh`, cần cập nhật), và `tests/test_checker_fixtures.py` không thu thập được (import `parse_ruleset`, API khác bản `thảo`), nên điều kiện "checker chính xác trên fixture" của `minanh` chưa chạy.
  **Trạng thái (2026-12-27):** **Một phần.** `policies/` có `noop`, `static` (ID 0-12), `mock_aggressive`, `stress_sc4`; fixture ruleset ở `tests/fixtures/nft/` (viết tay) và `tests/fixtures/nft_real/` (chụp từ gateway lab). Còn hai ca `tests/test_policies_mock.py::test_mock_aggressive_22_id_moi_vi_pham_deu_bi_can_thiep` fail trên `thảo` (kỳ vọng fail-open cũ của `minanh`, cần cập nhật), và `tests/test_checker_fixtures.py` không thu thập được (import `parse_ruleset`, API khác bản `thảo`), nên điều kiện "checker chính xác trên fixture" của `minanh` chưa chạy.
* **TV4:** Chuẩn bị bộ test (seed 30.000+) trong `test_private/`, mã hóa và commit hash vào `scenarios/test.sha256` chậm nhất 27/12; review chéo checker.  
  **Verify:** Hash có trong Git; `test_private/` không bị Git track.  
  **Trạng thái (2026-12-27):** **Chưa thấy.** Không đọc `test_private/` (theo quy ước). `scenarios/test.sha256` không có trên `thảo` hay `origin/dev`, `origin/mạnh`, `origin/minanh`, `origin/minh` (`git ls-tree`); `.gitignore` đã có `test_private/`; chưa thấy ghi nhận review chéo checker.
  **Trạng thái (2026-12-27):** **Chưa thấy.** Không đọc `test_private/` (theo quy ước). `scenarios/test.sha256` không có trên `thảo` hay `origin/dev`, `origin/mạnh`, `origin/minanh`, `origin/minh` (`git ls-tree`); `.gitignore` đã có `test_private/`; chưa thấy ghi nhận review chéo checker.

**Báo cáo và deliverables cuối cụm:**

* Model 1\.  
* Checker và fixture.  
* Hash bộ test.

### **Cụm 3 (28–29/12): Pilot và freeze**

* **TV1:** Chạy pilot bằng model 1, seed 20.000–20.099, với số lượng episode giới hạn.  
  **Verify:** `off` và `on` chạy hoàn tất; checker đọc được snapshot; có số đo sơ bộ thời gian một episode.  
  **Cổng quyết định:** Nếu vượt 46 phút/episode, 60 episode không thể hoàn thành trong thời gian còn lại. Phải báo thầy ngay.  
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Lab chưa nạp được model PPO thật (chỉ `ppo_mock`; `controller/` và `policies/` không có đoạn nạp model). Chưa có số đo thực thời gian một episode 200 bước (tổng 108 episode ≈ 30,5 giờ ở SPEC §11 là phép tính từ số đo, không phải đo trực tiếp).
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Lab chưa nạp được model PPO thật (chỉ `ppo_mock`; `controller/` và `policies/` không có đoạn nạp model). Chưa có số đo thực thời gian một episode 200 bước (tổng 108 episode ≈ 30,5 giờ ở SPEC §11 là phép tính từ số đo, không phải đo trực tiếp).
* **TV2:** Viết tiêu chí loại episode; chạy script kiểm tra điều kiện freeze (model, config, shield và checker đã commit; hash bộ test có từ trước); tạo tag `freeze-v1` lúc 29/12, 20:00.  
  **Verify:** Script xác nhận đạt; tag tồn tại.  
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có script kiểm điều kiện freeze, chưa có tag, chưa có tiêu chí loại episode dạng tài liệu riêng.
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có script kiểm điều kiện freeze, chưa có tag, chưa có tiêu chí loại episode dạng tài liệu riêng.
* **TV3:** Tiếp tục train model 2 và model 3 nối tiếp nhau; soạn flowchart pipeline bằng Mermaid trong `docs/pipeline.md`.  
  **Verify:** Mỗi model có log training và checksum; flowchart khớp SPEC §3 và §4.0.  
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có model 2 và 3. `docs/pipeline.md` đã có (184 dòng, 5 khối Mermaid); chưa đối chiếu với SPEC §3 và §4.0.
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có model 2 và 3. `docs/pipeline.md` đã có (184 dòng, 5 khối Mermaid); chưa đối chiếu với SPEC §3 và §4.0.
* **TV4:** Xác minh hash `test.sha256`; xây dựng dashboard đọc `results/` (chỉ dữ liệu pilot, không đọc `test_private/`).  
  **Verify:** Hash khớp Git; dashboard hiển thị được dữ liệu pilot.  
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có hash để xác minh (xem Cụm 2, TV4); chưa thấy dashboard trong repo (SPEC dòng 410 chỉ nêu là tùy chọn).
  **Trạng thái (2026-12-27):** **Chưa đến hạn.** Chưa có hash để xác minh (xem Cụm 2, TV4); chưa thấy dashboard trong repo (SPEC dòng 410 chỉ nêu là tùy chọn).

**Báo cáo và deliverables cuối cụm:**

* Tag `freeze-v1`.  
* Kết quả pilot.  
* Số đo thời gian sơ bộ.

**Điểm quyết định 29/12, 20:00:** Nếu chưa có model 1 thì không tạo tag freeze, đồng nghĩa mất khoảng thời gian dự phòng. Phải báo thầy.

### **Cụm 4 (30–31/12): Chạy test và báo cáo thầy**

**Trạng thái (2026-12-27):** Chưa đến hạn; chưa chạy episode test nào. Điều kiện cần trước: model 1 dùng được (O23, O24), hash bộ test, tag `freeze-v1`.

**Trạng thái (2026-12-27):** Chưa đến hạn; chưa chạy episode test nào. Điều kiện cần trước: model 1 dùng được (O23, O24), hash bộ test, tag `freeze-v1`.

* **TV1:** Chạy ngay sau freeze theo thứ tự:  
  * P1: No-op, off, on trên G1, G4, G5 và benign-only.  
  * P2: Static.  
  * P3: G3.  
  * P4: G1 với HTTP flood và port scan.  
* Tổng cộng 60 episode, ước tính khoảng 17,7 giờ, hoàn thành khoảng 30/12, 14:00. Tiếp theo chạy P5 (G2), rồi P6 và P7 khi model 2 và 3 có tag riêng.  
  **Verify:** Mỗi episode có decision log, snapshot thô, checker chạy được và vượt qua gate.  
* **TV3:** Tính metric an toàn (RQ1) theo các lô episode đã hoàn thành.  
  **Verify:** SC4 ghi "chưa quan sát" nếu PPO không gặp rule unmanaged; không trộn số mock aggressive vào số PPO. Gắn tag riêng cho model 2 và model 3 khi hoàn thành.  
* **TV2:** Phân tích DENY/SUBSTITUTE mức 1\.  
  **Verify:** Có bảng số lần DENY, SUBSTITUTE và mitigation theo ba nhóm bước; không đưa ra kết luận nhân quả (theo SPEC §12.1). Theo dõi tỷ lệ episode bị loại.  
* **TV4:** Tính metric hiệu năng (RQ2, RQ3) và hoàn thiện dashboard.  
  **Verify:** Có bảng availability, benign impact và latency; ghi rõ n=3 chỉ mang ý nghĩa mô tả.

**Báo cáo và deliverables cuối cụm:**

Báo cáo thầy ngày 31/12, 18:00, cần nêu rõ:

* RQ nào đã có dữ liệu.  
* RQ nào còn thiếu.  
* Phần nào chưa chạy.  
* P1–P4 đã hoàn thành hay chưa.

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
   *Cập nhật 2026-12-27:* sim đã có ở `origin/mạnh` (`sim/env.py`, `models/model1/`) nhưng chưa ráp vào `thảo` và còn lệch SPEC (`docs/review.md` O23–O25, Y18).
   *Cập nhật 2026-12-27:* sim đã có ở `origin/mạnh` (`sim/env.py`, `models/model1/`) nhưng chưa ráp vào `thảo` và còn lệch SPEC (`docs/review.md` O23–O25, Y18).
4. **Rủi ro môi trường lab:** Máy lab phải chạy liên tục khoảng 18 giờ sau freeze. Máy Windows có thể cần Docker Desktop hoặc VM Linux; khả năng tương thích với `nft` hiện chưa được kiểm chứng.

## **6\. Lưu ý triển khai**

Bản kế hoạch này chưa tạo hoặc chỉnh sửa bất kỳ file nào trong repository.

Sau khi thống nhất kế hoạch:

* Copy nội dung vào thư mục `docs/`.  
* Cập nhật `docs/progress.md`.  
* Kiểm tra trạng thái Git trước khi commit.  
* Đảm bảo không commit nội dung `test_private/`.

