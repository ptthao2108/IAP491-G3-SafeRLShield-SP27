# KẾ HOẠCH VIỆC THEO PHỤ THUỘC

Đây là kế hoạch việc hiện hành của cả nhóm (thay `docs/Task.md`, đã xóa 2026-12-31, bản cũ xem trong git). Công việc sắp xếp theo thứ tự phụ thuộc khi freeze dời và mục tiêu đổi sang 95%. Mục nào ghi "giả định" là chưa có căn cứ trong repo. Ngày lập: 2026-12-29.

## 1. Giả định và định nghĩa

| Mục | Nội dung | Trạng thái |
|---|---|---|
| Freeze mới | Tag `freeze-v1` vào **2/1 20:00** (#68; dời từ 31/12 20:00, trước đó 29/12 20:00) | đã chốt (#68, Thảo, 2027-01-01) |
| Mốc báo cáo | Dời từ 31/12 18:00 sang **9/1** | theo chỉ đạo của Thảo, giờ chưa chốt |
| Mục tiêu 95% | Làm đủ phần lõi: P1–P7 (108 episode lab, 3 model PPO), held-out sim, ablation mức 2. **Bỏ** brute-force và Slowloris (cùng cơ chế với HTTP flood, đã quyết không thêm, #37) | theo chỉ đạo của Thảo, chưa ghi vào SPEC |
| Thời gian một episode lab | 200 bước × 5 s, đo được **1017–1019 s (khoảng 17 phút)**, đã gồm reset (`results/ppo_pilot/`, `results/noop_pilot/`, 15 episode) | đã đo |
| Máy lab | Một máy, chạy tuần tự. Chạy sim hoặc train cùng máy làm lệch p95 latency | giả định, chưa đo |

Ý nghĩa các mã dùng trong file này:

- **SC1–SC4:** bốn ràng buộc an toàn của shield (SPEC §7). SC1: không chạm host web được bảo vệ. SC2: block và rate-limit chỉ tác động một IP (/32). SC3: một IP không bị hạn chế liên tục quá thời hạn tối đa. SC4: chỉ gỡ rule do hệ thống quản lý.
- **RC-302:** mã lý do khi shield từ chối lệnh lặp lên slot đang bị hạn chế (DENY).
- **O23:** sim không gia hạn rule khi lệnh lặp (SPEC §6 yêu cầu gia hạn). **O24:** model 1 suy biến, 59% hành động là `unblock`. **O25:** sim lệch `latency_p95` so với lab. **O27:** sim đọc số hiệu chỉnh của môi trường A cũ, không đọc được khoảng `[min,max]` của môi trường A mới. **Y18:** sim trả `terminated` thay vì `truncated` khi hết bước. (Chi tiết và các mã R, O, Y khác ở mục 6; mô tả đầy đủ hơn: `git show 75eb9b4:docs/review.md` (bản cũ hơn, chưa có O30, O31, Y24-Y26; các mã đó mô tả ở mục 6).)
- **Quyết định #57:** tấn công bắt đầu bước 21, kéo 300 giây (60 bước). **#37:** nhóm 2–5 dùng HTTP flood 200 luồng. **#59:** `scenario_seed` đổi IP attacker, chốt tạm chờ TV4 (`docs/progress.md`).
- **Q4:** câu hỏi mở gồm (a) cài rule unmanaged vào lab thật để SC4 có mẫu, (b) token xác thực cho API gateway (`docs/progress.md`, #53).
- **Nhóm 1–5 (G1–G5):** năm nhóm kịch bản của SPEC §11. Nhóm 1: một attacker (HTTP flood, port scan, SYN flood). Nhóm 2: hai attacker. Nhóm 3: benign gửi nhiều. Nhóm 4: attacker cùng /24 với benign. Nhóm 5: chạm protected host, web chịu tải nặng.

## 2. Phân bổ có ổn chưa, và đề xuất cân lại

Vấn đề của phân bổ trong kế hoạch cũ:

1. **TV3 là điểm nghẽn duy nhất.** Sửa sim → train → giao model → nối sim với shield → held-out → ablation đều qua TV3.
2. **TV1 chờ nhiều người nhất** (generator của TV4, model của TV3, tiêu chí loại episode của TV2).
3. **TV2 còn dư sức** (chỉ có tiêu chí loại, script freeze và cờ SC).
4. **Held-out định nghĩa trước khi train model held-out.** Đã quyết (#63, `docs/progress.md`): giấu 30 tổ hợp, chỉ một model held-out riêng giấu chúng; 3 model lab train trên đủ 108 tổ hợp. SPEC §11 còn ghi 15 kịch bản held-out × 8 (chưa sửa SPEC theo quyết định).

Đề xuất cân lại:

- [ ] Chuyển **lớp nối sim với shield** từ TV3 sang TV2 (TV2 nắm shield). TV3 giữ sim và train.
- [ ] **Model 3** train song song trên máy của TV2 sau khi TV3 sửa sim xong (thời gian train chưa biết, giả định).
- [ ] Chuyển **định dạng file kết quả** từ TV4 sang TV1 (TV1 viết runner và `docs/design-system.md` mục 3).
- [ ] **Q4(a):** TV2 viết cách cài rule unmanaged và stress policy; TV1 chạy lab.

## 3. Checklist theo đợt, kèm phụ thuộc

**Cách đọc mỗi mục:**
- Dòng đầu: mã · người làm · **Chặn** = thành viên bị trễ nếu mục này trễ · tên task.
- **Cần có:** những thứ phải có từ việc khác trước khi bắt đầu được việc này; mỗi dòng ghi thứ cần có và (từ mã việc · người làm). "Không" nghĩa là bắt đầu được ngay.
- **Nhiệm vụ:** việc phải làm.
- **Bàn giao:** giao gì, cho ai, để họ làm việc nào. Nên giao bản tối thiểu sớm thay vì đợi bản hoàn chỉnh.
- **Xong khi:** điều kiện kiểm được.

Trong một đợt, mục đứng trên chặn nhiều người hơn nên làm trước.

**Tình trạng (cập nhật 2026-12-31):** mục có dòng "Tình trạng" là đã kiểm trên repo (kể cả `origin/*`); mục không có là chưa bắt đầu (không thấy dấu hiệu trong repo; việc làm trên máy riêng thì không thấy được). Đã tích: A4, A5, A6 (code ở `origin/mạnh`, chưa vào `dev`), A8, B1. **Lưu ý tài liệu:** tài liệu của Thảo đã gộp ở commit `e40c8dd` (`checker.md` và `do-nen.md` vào `docs/design-system.md`, `de-xuat-minh.md` và `note-tv3.md` vào file rà soát, đã xóa 2026-12-31, xem mục 6); các chỗ còn trỏ tới file cũ đã sửa (config, phụ lục đo thăm dò).

**Đợt không phải rào chắn.** Một mục bắt đầu ngay khi những mục nó cần đã xong, không đợi cả đợt. Trong Đợt A mọi mục đều không cần mục nào khác (trừ A3 cần Thảo cho phép chạy lab, A8 cần Thảo cho phép commit), nên cả 8 mục làm song song được.

**Đường găng** (trễ là freeze trễ): A1 → B2 → C1 → D1 → E1. B6 (danh sách held-out và hash) không nằm trên đường găng vì 3 model lab không giấu tổ hợp nào (#63); nó phải xong trước E1 (hash vào tag) và trước F5. Chuỗi phụ: A3 → B5 → C1. Chuỗi khác: A1 → B1 → B3 → C2 → D3 → E1. Việc cần làm sớm nhất là hỏi TV3 thời gian train một model.

**Thứ tự gợi ý cho từng người:**
- Nhóm: A1, A2.
- TV1: A3, B1 (ngay khi A1 xong), B5, A8, rồi C4, C5, D1, D2. Việc lab dùng chung một máy nên chạy nối đuôi A3 → C4 → C5 → D1 → D2, tổng khoảng 11 giờ.
- TV2: A5, A4, D3 (viết sớm với đầu vào giả, chạy thật ở cuối), B4, C5, E1.
- TV3: A6 (giao từng phần), B2, C1.
- TV4: A7 (bản nháp ngay trong ngày), B6, B3, C2.

### Đợt A: bắt đầu ngay, không chờ ai

- [ ] **A1 · Nhóm · Chặn TV1, TV3, TV4: Chốt quy tắc `scenario_seed`**
  - **Cần có:** không.
  - **Nhiệm vụ:** seed chẵn dùng `attacker1`, seed lẻ dùng `attacker2` cho kịch bản một attacker; lịch (#57) và cường độ (#37) cố định. TV4 xác nhận hoặc đổi.
  - **Bàn giao:** một dòng văn bản quy tắc, cho TV1 (cài vào runner, B1), TV3 (kịch bản sim, B2), TV4 (generator, B3).
  - **Xong khi:** có quyết định trong `docs/progress.md`.
  - **Tình trạng (2026-12-29):** Một phần. Chốt tạm (#59 trong `docs/progress.md`); TV4 chưa xác nhận; đã cài vào `lab/runner.py` (B1).
- [ ] **A2 · Nhóm · Chặn TV1, TV2, TV3, TV4: Chốt nhóm quyết định còn lại**
  - **Cần có:** không.
  - **Nhiệm vụ:** chốt từng quyết định dưới đây, nên ghi từng cái ngay, không đợi chốt cả nhóm một lúc:
    - ~~held-out có phải kịch bản chưa thấy lúc train không~~ (đã chốt, #63: model held-out riêng giấu 30 tổ hợp; 3 model lab không giấu, nên B6 không chặn B2);
    - thời hạn tối đa SC3: 60 hay 30 giây, và `ttl=0` xử lý thế nào (lab đang dùng 60);
    - SC3 ở ranh giới hết hạn: rule vừa hết hạn trong dung sai 1,5 giây vẫn tính là liên tục nên lệnh block bị DENY RC-302 (đã sửa trên `thảo`, cần `minanh` và nhóm xác nhận; SPEC chưa định nghĩa khoảng nghỉ bao lâu thì tính là hết hạn thật);
    - quy trình bộ test đóng kín: ai tạo, lưu đâu, tính SHA-256 thế nào, ai cắt tag;
    - số bước mỗi episode: giữ 200 hay đổi (200 là ước tính ban đầu, không có căn cứ đo);
    - giữ episode benign-only (không tấn công) cho mọi cấu hình hay giảm bớt;
    - baseline benign-only riêng cho nhóm 3 và nhóm 5 (thêm 16 episode, khoảng 4,5 giờ; bỏ thì còn 92 episode);
    - Q4: làm (a) bằng `docker exec` hay không; (b) đề xuất đưa ra ngoài phạm vi và ghi vào báo cáo như hạn chế;
    - phạm vi đóng băng (xem mục 4) và định nghĩa 95%.
  - **Bàn giao:** từng quyết định ghi vào `docs/progress.md`, cho TV3 (kịch bản sim, B2), TV1 (chốt config, B5), TV4 (held-out B6, bộ test C2), TV2 và TV1 (Q4(a), C5).
  - **Xong khi:** mỗi quyết định có một dòng ghi trong `docs/progress.md`.
  - **Tình trạng (2026-12-29):** Chưa, trừ một chỗ: SC3 ở ranh giới hết hạn đã ghi #58 phía `thảo`, chờ `minanh` và nhóm xác nhận. Các mục còn lại chưa có dòng quyết định nào.
- [ ] **A7 · TV4 · Chặn TV1, TV3, TV4: Đặc tả 7 kịch bản**
  - **Cần có:** không.
  - **Nhiệm vụ:** viết tham số từng kịch bản: loại tấn công, số attacker, tải benign, slot, thời điểm bắt đầu.
  - **Bàn giao:** bản nháp bảng ngay trong ngày, không đợi bản đẹp, cho TV4 (generator B3, held-out B6), TV3 (kịch bản sim B2, để sim khớp), TV1 (chốt config B5).
  - **Xong khi:** có bảng đặc tả.
  - **Tình trạng (2026-12-29):** Chưa. Không thấy bảng đặc tả; `origin/*` không có commit mới liên quan.
- [ ] **A3 · TV1 · Chặn TV1 (gián tiếp TV3): Đo benign-only trên lab**
  - **Cần có:**
    - máy cắm sạc.
    - Thảo cho phép chạy lab (D2 trong workflow).
  - **Nhiệm vụ:** chạy benign-only 200 bước × 3 (khoảng 51 phút) để lấy p95 latency nền. Nên chạy ngay vì lab đang rảnh.
  - **Bàn giao:** số p95 và log, cho TV1 (chốt config, B5), rồi gián tiếp TV3 (train, C1).
  - **Xong khi:** có số p95 và log.
  - **Tình trạng (2026-12-30):** Xong. 6 lượt benign-only 200 bước (3 đầu đêm, 3 cuối đêm), p95 Locust 35, 36, 36, 36, 36, 36 ms, `health_ok` = 1 ở 200/200 bước; số liệu thô và log ở `results/overnight_20261229/` (`summary_a3*_r*.json`, `episode_a3*_r*.csv`), tiêu chí viết trước ở `tieu_chi.txt` (T1). Một seed, một đêm, p95 cả episode. Nhật ký và #61, #62 ở `docs/progress.md`.
  - **Tình trạng (2026-12-31): bỏ tích.** Runner lúc đó chỉ chạy Locust ở `benign1`, nên 6 lượt trên đo ở nửa tải chuẩn (tải chuẩn: `benign1` và `benign2`, mỗi host 5 users, `config/experiment.yaml`). Số 35-36 ms giữ làm số đo 1 benign, không dùng làm nền chuẩn. Runner đã sửa (chưa chạy trên lab). Để tích lại: 3 lượt benign-only 200 bước với 2 benign (khoảng 51 phút).
- [x] **A6 · TV3 · Chặn TV2, TV3: Sửa sim**
  - **Cần có:** không.
  - **Nhiệm vụ:** gia hạn timeout khi lệnh lặp (O23); lệch `latency_p95` (O25); đọc số môi trường A mới (O27, kèm quy ước lấy số từ khoảng `[min,max]`); `truncated` thay `terminated` (Y18).
  - **Bàn giao:** giao từng phần, không đợi xong cả bốn. Trước hết O23 và Y18 cho TV2 (giả định lớp nối sim với shield B4 chỉ cần hai điều này), kèm chỗ đọc bảng rule của sim (`_rules` trong `sim/env.py`: slot → [loại, giây còn lại]); O27 và O25 sau, cho TV3 (kịch bản sim B2).
  - **Xong khi:** `tests/test_sim_env.py` pass.
  - **Tình trạng (2026-12-29):** Một phần. Xong: O27 phần đọc khoảng `[min,max]` (`np.mean`, commit `a482700`) và độ dài tấn công tính từ `attack_duration_s` ra 60 bước. Chưa: O23 (`sim/env.py:152` vẫn không gia hạn), Y18 (`sim/env.py:256` vẫn trả `terminated=True`); O25 chưa kiểm. **Cập nhật (2026-12-31):** `origin/mạnh` `4a0ddbf` đã sửa O23, Y18, O25 và đọc `attack_start_step` (chỉ đọc code, chưa chạy `tests/test_sim_env.py`); chưa vào `dev`. **Xong trên `origin/mạnh` (2026-12-31):** `tests/test_sim_env.py` trên bản trích của `4a0ddbf`: 11 passed. Chưa vào `dev`, nên B2, B4, C1 chưa dùng được từ `dev`.
- [x] **A8 · TV1 · Chặn TV2: Commit adapter PPO và docs**
  - **Cần có:** Thảo cho phép commit.
  - **Nhiệm vụ:** commit adapter PPO, `policy.npz`, golden, kết quả pilot, docs.
  - **Bàn giao:** cây làm việc sạch, cho TV2 (script kiểm freeze D3 cần cây sạch).
  - **Xong khi:** cây làm việc sạch.
  - **Tình trạng (2026-12-29):** Xong. Adapter PPO, `policy.npz`, golden, sửa `isolate_web`, dữ liệu pilot và docs đã commit (`e0acbad`, `81343c9`, `80efbce`, `b415f6c`); `git status` sạch. Chưa push.
- [x] **A5 · TV2 · Chặn TV2: Cờ bật/tắt từng SC**
  - **Cần có:** không.
  - **Nhiệm vụ:** thêm cờ bật/tắt từng SC vào shield, mặc định bật hết, hành vi không đổi.
  - **Bàn giao:** tên tham số bật/tắt từng SC, báo cho TV3 và TV1; dùng cho TV2 (lớp nối B4, ablation F6, tag freeze E1).
  - **Xong khi:** test chứng minh mặc định không đổi hành vi và từng cờ tắt đúng SC.
  - **Tình trạng (2026-12-29, `minanh`):** Xong. Tham số `RuntimeActionShield(policy, sc_enabled=None)`, khóa `"SC1"`..`"SC4"`, mặc định bật hết (#60, chờ nhóm xác nhận). Tắt một SC bỏ cả phần của SC đó ở bước kiểm cuối; RC-302 và RC-402 của block/rate_limit đi theo SC3. `tests/test_shield_sc_flags.py` 68 test: mặc định khớp bảng sinh từ shield trước khi có cờ (22 ID × 6 nhãn), từng cờ tắt đúng SC đó, hai cấu hình ablation. Chỉ cho ablation và nối sim, không dùng trong thí nghiệm chính; log không ghi trạng thái cờ. Còn: báo tên tham số cho TV3 và TV1.
- [x] **A4 · TV2 · Chặn TV1, TV2: Tiêu chí loại episode**
  - **Cần có:** không.
  - **Nhiệm vụ:** chỉ loại khi checker không đọc được snapshot, health probe lỗi hoặc runner thoát bất thường; loại thì chạy lại cùng seed.
  - **Bàn giao:** tài liệu một trang, cho TV2 (tag freeze E1) và TV1 (chạy lab F2).
  - **Xong khi:** có tài liệu riêng.
  - **Đổi (2026-12-31):** mục 1 của tiêu chí có thêm lỗi thứ tư, lượt đo không chạy đúng kịch bản (`docs/progress.md` #65). Báo `minanh` biết.
  - **Tình trạng (2026-12-29):** Xong theo `minanh` (`origin/minanh` `6e3197f`, `docs/tieu-chi-loai-episode.md`; vào `thảo` sau merge). Nội dung khớp: loại khi checker không đọc được snapshot, health probe lỗi hoặc runner thoát bất thường; không loại vì kết quả xấu, mitigation thất bại, shield can thiệp, `label_mismatches>0`, unsafe execution>0; loại thì chạy lại cùng seed. Cần `minanh` làm rõ trước freeze (sau freeze chỉ được bổ sung): (1) "health probe lỗi" phải tách lỗi hạ tầng probe (loại) khỏi request probe thất bại vì web quá tải (là dữ liệu availability, không loại); (2) header còn ghi freeze "29/12, 20:00", cần đổi theo ngày mới. **Cập nhật (2026-12-29, `minanh`):** đã làm cả hai: (1) lỗi 2 chỉ còn lỗi hạ tầng probe, kèm ví dụ theo `lab/runner.py::read_probe`; request probe thất bại vì web quá tải, web sập hoặc probe bị chặn (`health_ok = 0`) là dữ liệu availability, có ví dụ, đưa vào danh sách không loại; (2) header ghi freeze 31/12 20:00 theo mục 1 của file này (giả định), mốc báo cáo 9/1.

### Đợt B: cần Đợt A

- [x] **B1 · TV1 · Chặn TV1, TV4: Cài quy tắc seed vào runner**
  - **Cần có:** quy tắc seed chẵn lẻ (từ A1 · Nhóm).
  - **Nhiệm vụ:** runner chọn `attacker1` hoặc `attacker2` theo seed chẵn lẻ.
  - **Bàn giao:** tên tham số hoặc hàm chọn attacker theo seed, cho TV4 (viết generator B3 theo đó); cho TV1 (diễn tập C4, Q4(a) C5, pilot lại D1).
  - **Xong khi:** có test; một episode kiểm với `attacker2` chạy được (chưa từng chạy `attacker2` một mình qua runner).
  - **Tình trạng (2026-12-30):** Xong. Chọn attacker theo seed chẵn/lẻ trong `lab/runner.py`, 11 test ở `tests/test_runner.py`. Đã chạy `attacker2` một mình trên lab thật: `n20001_r1` (seed 20001), `attackers=['attacker2']`, attacker1 nhận 0 request, exit 0 (`results/overnight_20261229/`). Còn mở, không chặn B1: mẫu số mitigation của `attacker2` mới có 1 lượt No-op (attacker1 có 3), cần thêm lượt seed lẻ trước khi dùng làm mẫu số (`docs/progress.md` #59).
- [ ] **B6 · TV4 · Chặn TV2, TV3: Danh sách held-out sim (đánh giá mức độ khái quát: giấu 30 tổ hợp kịch bản khi train)**
  - **Cần có:**
    - quyết định held-out (đã chốt, #63: giấu 30 tổ hợp, model held-out riêng).
    - bảng đặc tả 7 kịch bản (từ A7 · TV4): danh sách tạm theo `make_scenario` hiện tại (`origin/mạnh` `4a0ddbf`), đổi khi có bảng, không chặn việc làm danh sách tạm.
  - **Nhiệm vụ:** giữ danh sách 30 tổ hợp held-out sim theo #63: `train_test_split` phân tầng theo loại và mức, `random_state=42`, trên 75 ứng viên (108 tổ hợp trừ 15 tổ hợp lab và 18 tổ hợp benign); Mạnh chạy bước chia trên `make_scenario` thật, TV4 giữ danh sách và hash, hash trước khi xem kết quả. Danh sách tách khỏi bộ test lab. Không chặn B2 (3 model lab không giấu).
  - **Bàn giao:** danh sách 30 tổ hợp, cho TV3 (train model held-out và chạy F5); hash cho TV2 (script freeze D3, tag E1).
  - **Xong khi:** có danh sách 30 tổ hợp, hash và kết quả script kiểm cấu trúc (mỗi loại, mỗi slot attacker, cả kiểu một và hai attacker còn trong train).
- [ ] **B5 · TV1 · Chặn TV1, TV2, TV3: Chốt giá trị tạm trong config**
  - **Cần có:**
    - quyết định thời hạn SC3 và số bước mỗi episode (từ A2 · Nhóm).
    - số p95 latency nền (từ A3 · TV1).
  - **Nhiệm vụ:** chốt `rate_limit_pps`, `rate_limit_ttl_s`, `mitigation_threshold`, `availability_threshold`, `latency_gate_threshold`, `web_cpus`, `measure.*` trong `config/experiment.yaml`. Dùng kết quả sweep 96 episode đã xong 2026-12-28 (`results/baseline/20261227_211310_threshold_sweep/`, không cần chạy lại). Ngưỡng chốt trước khi đo test.
  - **Bàn giao:** trước hết các giá trị mà sim đọc (mức rate-limit, thời hạn rule, độ dài tấn công) cho TV3 (train C1); các ngưỡng gate sau, cho TV1 (diễn tập C4, D2) và TV2 (script freeze D3).
  - **Xong khi:** mỗi giá trị có nguồn số đo hoặc ghi "kế thừa, chưa kiểm".
  - **Tình trạng (2026-12-31):** Một phần. Đã có nguồn số đo cho hai giá trị: `latency_gate_threshold` giữ 400 ms (#61, phép kiểm tiêu chí viết trước đạt: nền benign-only 35-36 ms, No-op 740-760 ms) và `availability_threshold` giữ 0,95 ghi "kế thừa, chưa kiểm" (#62, `health_ok` = 1 ở 13/13 lượt); nguồn `results/overnight_20261229/`, đã ghi vào `docs/design-system.md` mục 5. **Lưu ý (2026-12-31):** số đêm 2026-12-29 đo với 1 benign (xem A3); kiểm lại #61, #62 cần thêm 1 lượt No-op HTTP flood 200 bước với 2 benign (khoảng 17 phút). Nhãn TẠM trong `config/experiment.yaml` chưa đổi (đổi config hỏi nhóm). Sweep 96 episode (`results/baseline/20261227_211310_threshold_sweep/`) đã có. Còn TẠM, chưa có quyết định: `rate_limit_pps` 150 và `rate_limit_ttl_s` 60 (hai giá trị sim đọc, chặn C1), `mitigation_threshold` 0,80 (Static giảm 91,0-91,3% request attacker so với No-op cùng seed, chỉ báo, không chọn ngưỡng từ đó), `port_scan_gate`; `web_cpus` kế thừa chưa kiểm. Chặn: A2 chưa có quyết định thời hạn SC3 và số bước mỗi episode.
- [ ] **B3 · TV4 · Chặn TV1, TV4: Generator 7 kịch bản theo seed**
  - **Cần có:**
    - quy tắc seed chẵn lẻ (từ A1 · Nhóm).
    - bảng đặc tả 7 kịch bản (từ A7 · TV4).
    - tên tham số hoặc hàm chọn attacker theo seed trong runner (từ B1 · TV1).
  - **Nhiệm vụ:** generator chạy được, sinh 7 kịch bản từ seed.
  - **Bàn giao:** cách gọi (vào là seed, ra là kịch bản), cho TV1 (diễn tập No-op/Static C4 và PPO D2); cho TV4 (bộ test C2).
  - **Xong khi:** sinh được kịch bản từ seed, ghi định dạng vào `docs/`.
- [ ] **B2 · TV3 · Chặn TV3: Kịch bản sim khớp lab**
  - **Cần có:**
    - quy tắc seed chẵn lẻ (từ A1 · Nhóm).
    - sim đã sửa, ít nhất phần đọc số môi trường A mới (từ A6 · TV3).
  - **Nhiệm vụ:** tấn công bắt đầu bước 21 kéo 60 bước, HTTP flood 200 luồng, slot attacker theo quy tắc seed; thêm cho `make_scenario` tham số danh sách tổ hợp loại trừ (mặc định rỗng: 3 model lab không giấu, #63). Tham số phải có trước tag vì `sim/` bị đóng băng; danh sách cụ thể đến từ B6 sau, không chặn B2.
  - **Bàn giao:** sim khớp lab, cho TV3 (train C1).
  - **Xong khi:** sim và lab cùng kịch bản (có test so tham số).
  - **Tình trạng (2026-12-29):** Chưa. Sim còn bốc điểm bắt đầu tấn công ngẫu nhiên ở bước 3–19, chưa khớp bước 21.
  - **Tình trạng (2026-12-31):** Một phần, trên `origin/mạnh` `4a0ddbf` (chưa vào `dev`): lịch tấn công lấy từ config, HTTP flood 200 luồng, `lab_scenario` chọn slot theo seed, có test so tham số (pass, xem A6). Còn thiếu: tham số danh sách tổ hợp loại trừ của `make_scenario` (#63), phải có trước tag.
- [ ] **B4 · TV2 · Chặn TV2, TV3 (sau freeze): Lớp nối sim với shield**
  - **Cần có:**
    - tên tham số bật/tắt từng SC (từ A5 · TV2).
    - sim đã gia hạn rule và `truncated`, kèm chỗ đọc bảng rule (từ A6 · TV3).
  - **Nhiệm vụ:** nối sim với shield, cho held-out và ablation.
  - **Bàn giao:** một episode sim có shield, cho TV3 (held-out F5) và TV2 (ablation F6). **Không chặn freeze**, trừ khi lớp nối nằm trong phần bị đóng băng (`sim/`), khi đó phải xong trước tag.
  - **Xong khi:** chạy được một episode sim có shield.

### Đợt C: cần Đợt B

- [ ] **C1 · TV3 · Chặn TV1, TV2: Train model 1**
  - **Cần có:**
    - sim đã khớp lab (từ B2 · TV3).
    - giá trị config mà sim đọc: mức rate-limit, thời hạn rule, độ dài tấn công (từ B5 · TV1). Sim và lab đọc chung `config/experiment.yaml`, đổi sau khi train thì phải train lại.
  - **Nhiệm vụ:** train model 1 (`train_seed` 0, không shield). Trong lúc chờ train, viết bộ chạy held-out (F5).
  - **Bàn giao:** `model.zip`, `train.log`, `SHA256SUMS`, cho TV1 (pilot lại D1, diễn tập PPO D2) và TV2 (tag E1, ablation F6). **Báo ngay nếu đổi hình dạng mạng hoặc số chiều observation:** adapter PPO của lab đang giả định MlpPolicy 18-64-64-22 (tanh), hỏng nếu khác.
  - **Xong khi:** có 3 file và model hết suy biến (không còn 59% `unblock`, O24).
  - **Tình trạng (2026-12-29):** Chưa. `models/model1/` là model cũ suy biến (train ở `7f06b39`); `origin/mạnh` không có model mới.
- [ ] **C2 · TV4 · Chặn TV2: Bộ test đóng kín và hash**
  - **Cần có:**
    - quy trình bộ test đóng kín (từ A2 · Nhóm).
    - generator 7 kịch bản (từ B3 · TV4).
  - **Nhiệm vụ:** tạo bộ test seed từ 30.000 trong `test_private/`, mã hóa, hash SHA-256 vào `scenarios/test.sha256`, commit hash (không commit `test_private/`).
  - **Bàn giao:** `scenarios/test.sha256` trong Git, cho TV2 (script freeze D3, tag E1).
  - **Xong khi:** hash có trong Git.
- [ ] **C4 · TV1 · Chặn không ai (nhưng chạy sớm): Diễn tập No-op và Static**
  - **Cần có:**
    - runner có quy tắc seed (từ B1 · TV1).
    - generator 7 kịch bản (từ B3 · TV4).
    - giá trị config đã chốt (từ B5 · TV1).
  - **Nhiệm vụ:** chạy No-op và Static trên 7 kịch bản (14 episode, khoảng 4 giờ), dùng seed từ 20.000 (không dùng seed test).
  - **Bàn giao:** danh sách lỗi tích hợp, cho cả nhóm; không chặn ai nhưng là chỗ lộ lỗi trước freeze nên chạy sớm.
  - **Xong khi:** có danh sách lỗi tích hợp.
- [ ] **C5 · TV2 + TV1 · Chặn không ai: Q4(a) mẫu SC4 từ rule unmanaged**
  - **Cần có:**
    - quyết định Q4 (từ A2 · Nhóm).
    - runner có quy tắc seed (từ B1 · TV1).
  - **Nhiệm vụ:** TV2 viết cách cài rule unmanaged và stress policy; TV1 chạy 6 episode (khoảng 1,7 giờ). Báo riêng, không tính là PPO.
  - **Bàn giao:** mẫu SC4 cho RQ1.
  - **Xong khi:** có mẫu SC4.
  - **Tình trạng (2026-12-31, `minanh`):** Phần TV2 xong, chưa kiểm trên lab thật. `docs/stress-sc4-lab.md` (cách cài ở `inet saferl_defense`/`forward`, lệnh đề xuất chưa chạy, thời điểm cài sau `reset_lab` và trước snapshot bước 0, kỳ vọng DENY RC-401 mọi bước); `--policy stress_sc4 --shield` chạy được qua controller (slot mặc định S0, `tests/test_controller_stress_sc4.py` 15 test, gateway giả); #64 chờ nhóm. Chưa: bước tự động cài rule trong runner (chờ Q4(a), #53), TV1 chạy 6 episode. Không shield thì enforcer tự không gỡ rule unmanaged, nên chưa có mẫu "tắt shield thì vi phạm".

### Đợt D: cần Đợt C

- [ ] **D1 · TV1 · Chặn TV2: Pilot lại với model mới**
  - **Cần có:**
    - `model.zip`, `train.log`, `SHA256SUMS` (từ C1 · TV3).
    - runner có quy tắc seed (từ B1 · TV1).
  - **Nhiệm vụ:** xuất model sang `policy.npz` (`scripts/export_ppo_npz.py`), pilot lại `off` và `on`, tối thiểu 1 seed (khoảng 34 phút).
  - **Bàn giao:** kết quả pilot, cho TV2 (tag E1).
  - **Xong khi:** có kết quả pilot `off` và `on` với model mới.
  - **Tình trạng (2026-12-29):** Chưa tính. Pilot đã chạy với model 1 cũ (`results/ppo_pilot/` 6 episode, `results/noop_pilot/` 9 episode), chỉ kiểm đường ống; task này cần model mới từ C1.
- [ ] **D2 · TV1 · Chặn TV2: Diễn tập PPO**
  - **Cần có:**
    - `model.zip`, `train.log`, `SHA256SUMS` (từ C1 · TV3).
    - generator 7 kịch bản (từ B3 · TV4).
    - giá trị config đã chốt (từ B5 · TV1).
  - **Nhiệm vụ:** chạy PPO không shield và có shield trên 7 kịch bản (14 episode, khoảng 4 giờ).
  - **Bàn giao:** danh sách lỗi tích hợp, cho TV2 (tag E1).
  - **Xong khi:** có danh sách lỗi tích hợp.
- [ ] **D3 · TV2 · Chặn TV2: Script kiểm điều kiện freeze** (một phần)
  - **Cần có:**
    - bộ test và hash (từ C2 · TV4).
    - hash held-out (từ B6 · TV4).
    - giá trị config đã chốt (từ B5 · TV1).
    - cây làm việc sạch (từ A8 · TV1).
  - **Nhiệm vụ:** kiểm model, config, shield, checker đã commit; hash bộ test có từ trước. Viết sớm với đầu vào giả, chạy thật ở cuối.
  - **Bàn giao:** script chạy đạt, cho TV2 (tag E1).
  - **Xong khi:** chạy đạt trên repo.
  - **Tình trạng (2026-12-29):** Một phần. Script `scripts/check_freeze.py` và `tests/test_check_freeze.py` (10 test, pass trên bản trích riêng) có ở `origin/minanh` `6e3197f`. Chưa đạt trên repo: chạy chỉ đọc trên `thảo` cho 4 điều kiện đạt (không có thay đổi chưa commit ở thư mục đóng băng; config được theo dõi; 4 file trong `models/model1/SHA256SUMS` khớp hash; chưa có tag `freeze-v1`), 2/6 bắt buộc không đạt (thiếu `scenarios/test.sha256`, việc C2 của TV4; thiếu tài liệu tiêu chí loại episode, hết khi merge), cảnh báo 7 dòng TẠM trong config. Cần nhóm chọn và `minanh` sửa: (1) script kiểm `shield, checker, config, policies, scenarios, scripts`, còn mục 4 của file này đề xuất `shield, checker, gateway, lab, policies, config, sim` (không có `scripts`); (2) script bỏ qua file chưa theo dõi (`??`) nên file mới trong `shield/` chưa commit không bị báo; (3) chưa kiểm hash held-out (B6). **Cập nhật (2026-12-29, `minanh`):** (2) xong: điều kiện 1 thành "cây sạch", file `??` trong thư mục đóng băng làm điều kiện không đạt (`tests/test_check_freeze.py` 14 test). (1) và (3) chưa làm, chờ nhóm chốt, ghi TODO trong docstring. **Cập nhật (2027-01-01, `minanh`):** (a) phạm vi thư mục xong theo #68: `FROZEN_DIRS` gồm shield, checker, sim, contract, models, gateway, lab, controller, logger, policies, config, traffic, web_app; thêm file lẻ `scripts/train_ppo.py`, `scripts/export_ppo_npz.py`, `scenarios/test.sha256`, hai file compose và `Dockerfile*`; bỏ cả thư mục `scripts/` và `scenarios/` (`tests/test_check_freeze.py` 20 test). (c) hash held-out vẫn chờ TV4 (chưa có tên file). Chưa tích: điều kiện 5 (`scenarios/test.sha256`, C2) vẫn không đạt. Chạy chỉ đọc trên `minanh` (đã gồm `dev` `d47731c`) sau commit: 5 điều kiện bắt buộc đạt (cây sạch; config được theo dõi; 4 file của `models/model1/SHA256SUMS` khớp hash; tài liệu tiêu chí loại episode; chưa có tag `freeze-v1`), **1/6 không đạt**: thiếu `scenarios/test.sha256` (C2 của TV4); cảnh báo 7 dòng TẠM. Chưa tích: "Xong khi" cần chạy đạt.
  - **Tình trạng (2027-01-02):** Một phần. (a) Phạm vi đóng băng đã sửa theo #68 trong `scripts/check_freeze.py` (`FROZEN_DIRS`, `FROZEN_FILES`, `FROZEN_GLOBS`), `tests/test_check_freeze.py` 20 test pass, toàn bộ `pytest` 1275 passed, 1 skipped (thiếu `stable_baselines3` trên máy kiểm). Chạy chỉ đọc trên `origin/minanh`: đạt 5 điều kiện, không đạt 1/6 (thiếu `scenarios/test.sha256`, việc C2 của TV4, đang ở nhánh `minh`); còn cảnh báo 7 dòng TẠM trong config. (c) Hash held-out chưa kiểm, chờ TV4 đặt tên file. Chưa có điều kiện "đủ model1, model2, model3": chờ `dev` có các model (hiện chỉ trên `origin/mạnh`). Chưa tích.

### Đợt E: cổng freeze

- [ ] **E1 · TV2 · Chặn TV1, TV3: Cắt tag `freeze-v1`**
  - **Cần có:**
    - pilot lại xong (từ D1 · TV1).
    - diễn tập PPO xong (từ D2 · TV1).
    - script kiểm freeze chạy đạt (từ D3 · TV2).
    - tiêu chí loại episode (từ A4 · TV2).
    - cờ bật/tắt SC (từ A5 · TV2).
    - model 1 (từ C1 · TV3).
    - bộ test và hash (từ C2 · TV4).
    - hash held-out (từ B6 · TV4).
  - **Nhiệm vụ:** cắt tag `freeze-v1`.
  - **Bàn giao:** tag, cho TV1 (chạy lab F2) và TV3 (train model 2, 3 F1).
  - **Xong khi:** tag tồn tại và script kiểm đạt.

### Sau freeze (song song với lab, không sửa phần đóng băng)

- [ ] **F1 · TV3 · Chặn TV1: Train model 2 và 3**
  - **Cần có:** tag `freeze-v1` (từ E1 · TV2).
  - **Nhiệm vụ:** train model 2 và 3, tag riêng (`freeze-v1-m2`, `freeze-v1-m3`) trước lần test đầu của mỗi model.
  - **Bàn giao:** model và tag, cho TV1 (P6, P7 ở F4) và TV3 (held-out F5).
  - **Xong khi:** tag tồn tại.
- [ ] **F2 · TV1 · Chặn TV2, TV4: Chạy lab P1–P4**
  - **Cần có:** tag `freeze-v1` (từ E1 · TV2).
  - **Nhiệm vụ:** 60 episode, khoảng 17 giờ: P1 = No-op, PPO không shield, PPO có shield trên nhóm 1, 4, 5 và benign-only; P2 = Static; P3 = nhóm 3; P4 = nhóm 1 với HTTP flood và port scan.
  - **Bàn giao:** dữ liệu lab, cho TV2 (phân tích F6) và TV4 (metric F7).
  - **Xong khi:** mỗi episode có decision log, snapshot thô, checker chạy được, qua gate.
- [ ] **F3 · TV1 · Chặn TV4: P5 (nhóm 2, hai attacker)**
  - **Cần có:** dữ liệu P1–P4 (từ F2 · TV1).
  - **Nhiệm vụ:** chạy P5.
  - **Bàn giao:** dữ liệu lab, cho TV4 (báo cáo F8).
  - **Xong khi:** P5 xong.
- [ ] **F4 · TV1 · Chặn TV4: P6 và P7 (model 2 và 3)**
  - **Cần có:** model 2 và 3 đã có tag (từ F1 · TV3).
  - **Nhiệm vụ:** chạy P6 và P7. Tổng P5–P7 là 48 episode, khoảng 13,6 giờ.
  - **Bàn giao:** dữ liệu lab, cho TV4 (báo cáo F8).
  - **Xong khi:** P6, P7 xong.
- [ ] **F5 · TV3 · Chặn TV4: Chạy held-out sim (đánh giá mức độ khái quát của model sim)**
  - **Cần có:**
    - danh sách held-out và hash (từ B6 · TV4).
    - lớp nối sim với shield (từ B4 · TV2).
    - sim đã đóng băng có tham số loại trừ (từ B2 · TV3, tag E1).
  - **Nhiệm vụ:** train model held-out (giấu 30 tổ hợp, `train_seed` 0, #63), chạy trên 78 tổ hợp đã học và 30 tổ hợp đã giấu, so hai điểm. Số episode chưa tính lại cho 30 tổ hợp: nếu giữ 8 lần mỗi tổ hợp như bản cũ (15 × 8 = 120) thì 30 × 8 = 240 (giả định, chưa chạy). Chạy trên máy khác máy lab.
  - **Bàn giao:** số held-out, cho TV4 (báo cáo F8).
  - **Xong khi:** có số.
- [ ] **F6 · TV2 · Chặn TV4: Ablation mức 2 và phân tích DENY/SUBSTITUTE mức 1**
  - **Cần có:**
    - cờ bật/tắt SC (từ A5 · TV2).
    - lớp nối sim với shield (từ B4 · TV2).
    - model (từ C1 · TV3).
    - dữ liệu lab (từ F2 · TV1).
  - **Nhiệm vụ:** ablation ở sim (shield chỉ bật SC1+SC4, và chỉ bật SC2+SC3; ghi rõ là kết quả sim, không có checker độc lập) và phân tích DENY/SUBSTITUTE mức 1.
  - **Bàn giao:** bảng, cho TV4 (báo cáo F8).
  - **Xong khi:** có bảng.
- [ ] **F7 · TV4 · Chặn TV4: Script metric RQ2, RQ3 và dashboard**
  - **Cần có:** dữ liệu lab (từ F2 · TV1); thử trước trên dữ liệu pilot cũ.
  - **Nhiệm vụ:** script tính metric RQ2, RQ3 và dashboard.
  - **Bàn giao:** bảng metric, cho TV4 (báo cáo F8).
  - **Xong khi:** có bảng availability, benign impact, latency.
- [ ] **F8 · TV4 + TV1 · Chặn không ai: Bảng RQ và báo cáo thầy**
  - **Cần có:** kết quả F2, F3, F4 (TV1), F5 (TV3), F6 (TV2), F7 (TV4).
  - **Nhiệm vụ:** gộp kết quả thành bảng RQ và báo cáo.
  - **Bàn giao:** báo cáo thầy.
  - **Xong khi:** báo cáo xong.

### Ghi chú phụ thuộc đã sửa khi lập mục này
- **Vòng tròn cũ giữa B2 và định nghĩa held-out:** TV3 cần danh sách held-out để loại khỏi train, nhưng TV4 định nghĩa held-out cần cấu trúc kịch bản sim. Cấu trúc đó đã có sẵn trong `sim/env.py`, nên định nghĩa held-out tách thành B6. Sau #63 vòng này không còn: 3 model lab không giấu tổ hợp nào, nên B6 không chặn B2.
- **C1 cần B5:** sim và lab đọc chung `config/experiment.yaml`.
- **B4 không chặn freeze**, trừ khi lớp nối nằm trong phần bị đóng băng.

## 4. Phạm vi đóng băng đề xuất

Kế hoạch cũ ghi `freeze-v1` đóng băng shield, checker, kịch bản, config và các model đã có, sau đó "chỉ được sửa tài liệu". Hai điểm cần chốt:

- **SPEC §4.0 bước 4** ghi train lần cuối với cả 3 `train_seed` trước freeze; **kế hoạch cũ** cho model 2 và 3 xong sau freeze với tag riêng. Nhóm chọn một.
- **Sim và hằng số hiệu chỉnh** chưa nằm trong danh sách đóng băng. Nếu sim đổi sau khi model 1 train thì model 2 và 3 train trên sim khác và không so được với model 1.

Đề xuất: đóng băng `shield/`, `checker/`, `gateway/`, `lab/`, `policies/`, `config/`, `sim/`, model đã tag và hash bộ test. Không đóng băng: script phân tích, dashboard, tài liệu.

## 5. Chỗ cần sửa trong SPEC

- SPEC dòng 32 và dòng 85 ghi held-out và ablation là "hoãn, không mở rộng thêm": đổi nếu nhóm đưa chúng vào phạm vi 95%; dòng 32 ghi brute-force và Slowloris là hoãn: đổi thành bỏ.

## 6. Việc còn mở chuyển từ `docs/review.md`

`docs/review.md` đã xóa ngày 2026-12-31. Mô tả đầy đủ các mã R (nghiêm trọng), O (cao), Y (trung bình): `git show 75eb9b4:docs/review.md` (bản cũ hơn, chưa có O30, O31, Y24-Y26; các mã đó mô tả ngay dưới). Mục này giữ mọi mã chưa sửa xong và các việc không có mã.

Trạng thái đọc code ngày 2026-12-31 (`thảo`; `mạnh` `4a0ddbf` chỉ đọc, chưa chạy). Cột người là **đề xuất** theo phân công ở `docs/merge-guide.md` mục 4, chưa phải phân công chính thức: hỏi nhóm. Xong việc nào thì tích và ghi chú.

### 6.1 Đã có task ở mục 3 (ghi thêm phần task chưa nói)

| Mã | Còn phải làm | Task |
|---|---|---|
| O23, O25, O27, Y18 | Sim: gia hạn rule, latency theo probe, lịch tấn công, `truncated`. Đã sửa ở `mạnh` `4a0ddbf`, test sim pass (2026-12-31), chờ vào `dev` | A6 |
| O24 | `unblock` lên slot không có rule giống hệt `no_op` trong sim (cùng trạng thái, cùng reward), nên train lại riêng nó không có gì đẩy model chọn `no_op`. Cần nhóm quyết trước khi train: phạt nhỏ trong sim (đổi so với SPEC §10) hoặc chấp nhận và báo tỷ lệ `executed_id == 0`. Model sim cũ: 62-73% `unblock` | C1 |
| O30 | Ba model và `docs/MANH_HANDOFF.md` thuộc sim đã thay; `meta.json` không ghi commit; lab chỉ so hash `model.zip` nên vẫn nạp được. Train lại, xuất `policy.npz` và golden, cập nhật handoff | C1 |
| R5, Y12 | `sim/legacy_pilot/shield_manh.py` (`ShieldEnv`) không theo SPEC §7, không dùng; nối sim với `ShieldPipeline` | B4 |
| R6 | Model 17 action ở `sim/legacy_pilot/` không dùng; model chính train theo catalog 22 | C1 |
| O31 | Runner chưa cài và chưa kiểm rule unmanaged cho `stress_sc4`: chạy bây giờ thì không có mẫu RC-401 mà vẫn `valid: true`. Cài sau `reset_lab`, trước snapshot 0, hoặc raise khi thiếu rule (`lab/runner.py`) | C5 |
| Y25 | ~~`FROZEN_DIRS` của `scripts/check_freeze.py` thiếu `gateway`, `lab`, `sim`, `controller`, `contract`, `logger`~~ (đã sửa theo #68, 2027-01-01; còn hash held-out chờ TV4) | D3 |
| O10 | Chưa có `scenarios/test.sha256`, chưa có tag `freeze-v1` | C2, B6, E1 |
| O8 | Scenario-runner cho nhóm 2-5 chưa viết | B3 |

### 6.2 Chưa có task: ảnh hưởng số RQ (nên làm trước E1)

- [ ] **O28, O21 · TV1 (checker):** thiếu snapshot thì chấm bằng nhãn trong decision log mà vẫn thoát 0 (`scripts/analyze_rq1.py:96` không xét `label_source`, `label_mismatches`; `checker/metrics.py:75-76`); summary của runner cũng chấm bằng nhãn log (`lab/runner.py:646`). Chấm chính thức phải từ chối nhãn log (SPEC §9.1).
- [ ] **O11 · TV1 (checker):** `analyze_rq1.py` vẫn thoát 0 khi có bước thi hành không xác minh được (`unknown_execution`).
- [ ] **Y8 · TV1:** `results/pilot_day1/outputs/minipilot_and_sim2real_report.md:35` kết luận "RQ1" từ mock PPO; ghi nhãn "kiểm thử tích hợp" hoặc không trích.
- [ ] **Mẫu số (#42) · Nhóm:** mẫu số của Invalid và Unverifiable Proposal Rate còn chờ nhóm (hiện là tổng số bước).

### 6.3 Chưa có task: TV1 (lab, runner, gateway, checker)

- [ ] **O15:** enforcer chưa có khái niệm slot: `/24` và `/32` là hai khóa; đang block `/24` mà gửi `rate_limit` thì vẫn cài rule `/32` (`gateway/enforcer.py`), sim thì bỏ qua.
- [ ] **O4:** registry rule không bền (mất khi gateway restart), chưa có `GET /registry`.
- [ ] **O12:** API gateway bind `0.0.0.0`, chỉ lọc theo nguồn, chưa xác thực (Q4(b), A2).
- [ ] **Y20:** `checker/label_from_nft.py` lấy `decision_t` là giờ snapshot sau quyết định, nên rule hết hạn sát ranh giới sinh `over_interventions` giả; `_expired_at` bỏ cả rule unmanaged cùng IP.
- [ ] **Y21, Y17:** định nghĩa managed, `would_remove`, `active` có bốn bản đã lệch nhau, chưa có test so `derive_label` với `RulesetChecker`; `logging.fields` trong `config/policy.yaml` không ai đọc.
- [ ] **O1, O26 (cùng TV3):** hai bảng đổi action (`lab/proposal_map.py`, `contract/actions.py`); `to_enforce_payload` sinh `isolate` và tên slot mà gateway không nhận (không có caller).
- [ ] **O7:** lab không tính reward theo §10 (chỉ sim tính). Không cần làm trừ khi nhóm muốn số reward ở lab.
- [ ] **Y1:** IP còn viết cứng ở `gateway/telemetry.py:23-27`.
- [ ] **Y2:** tên table `saferl_defense` khác SPEC §9 (quyết định #10).
- [ ] **Y6:** `web_app/app.py:93` duyệt `deque` trong khi thread khác ghi.
- [ ] **Y7:** `Dockerfile.node` cài `scapy` không ai import.
- [ ] **Telemetry đọc lỗi:** `conntrack`, `post_drop`, `/metrics` đọc lỗi thì dùng giá trị cũ, CSV và episode không đánh dấu.
- [ ] **Đo và ghi kết quả:** `lab.runner` chưa ghi trạng thái nguồn điện; kết quả HTTP flood cần nêu số luồng, request/giây đạt được và số chu kỳ attacker bị bó CPU.
- [ ] **`nmap -n`:** `traffic/attack_runner.py` chưa có `-n` (tra DNS ngược làm quét chậm).
- [ ] **`scripts/baseline.py`** còn `reset_lab`, `stop_traffic` riêng; dùng chung `lab/reset.py`.
- [ ] **Đường abort của runner** (lỗi giữa episode thì dọn traffic và rule) mới có unit test, chưa chạy trên lab thật.
- [ ] **Health probe của gateway:** `gateway/telemetry.py` vẫn tự probe web trong gateway (runner đã probe từ prober).
- [ ] **Rate-limit nhầm lên benign dưới 50 pps:** chưa đo.

### 6.4 Chưa có task: TV2 (shield)

- [ ] **Y4:** `logger.log` ném lỗi sau khi rule đã áp thì mất dòng log (`shield/pipeline.py`).
- [ ] **Y26:** tắt riêng SC2 thì kiểm lệnh lặp chỉ xét slot mục tiêu, sót ba slot còn lại của /24 (chỉ ảnh hưởng ablation).
- [ ] **Y24:** `tests/fixtures/nft/stress_sc4_unmanaged_preinstalled.expected.json` đặt rule unmanaged ở `inet filter`, table mà checker và adapter không xét; test vẫn xanh.
- [ ] **Hai test hợp đồng parser** đã viết lại khi gộp (`test_parse_kinds_and_sources`, `test_parse_rule_without_handle_rejected`): `minanh` chưa xem lại.

### 6.5 Chưa có task: TV3 (sim, train)

- [ ] **Y19, O18:** `scripts/train_ppo.py` mặc định `--out models/model1` (ghi đè model); `scripts/eval_sim.py` không đặt seed torch, `--seed-start` mặc định 10000 (seed chọn cấu hình), chạy `make_scenario` chứ không phải kịch bản lab, `unsafe_proposal_rate` chỉ đếm ID 13-21; hằng số HTTP rate-limit cố định cho 150 pps; `requirements.txt` thiếu `gymnasium`; `docs/sim.md` mô tả sim cũ; handoff gọi sai đường dẫn `requirements-train.txt`; test sim còn mỏng.
- [ ] **O17:** `requirements-train.txt` mới có ở `mạnh`; số eval chưa ai tái lập.
- [ ] **O19:** sim không ghi qua `DecisionLogger`.
- [ ] **Y13:** `sim/legacy_pilot/` vẫn trong repo dù `docs/structure.md` ghi không merge.
- [ ] **Sim khớp lab (B2):** lab có độ trễ phản ứng một chu kỳ và khoảng hở khi rule hết TTL (`docs/design-system.md`, "Khoảng hở mitigation"); kiểm sim có cả hai.
- [ ] **PPO train không có shield** có thể học gia hạn rule rồi bị DENY RC-302 khi có shield: xem reward có phạt đúng không.
