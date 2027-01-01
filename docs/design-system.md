# Design system: thiết kế và thông số

File này gộp hai tài liệu của Thảo (`checker.md`, `do-nen.md`) và thêm phần thiết kế tổng thể, để thiết kế và thông số nằm một chỗ. Shield và sim không gộp vào đây vì file mô tả của `minanh` và `mạnh` còn do họ cập nhật: xem `docs/shield.md` (shield, decision log, test) và `docs/sim.md` (sim pilot cũ), `docs/MANH_HANDOFF.md` (sim và model 1). `docs/SPEC.md` vẫn là chuẩn đối chiếu; chỗ nào code lệch SPEC thì báo lại, không sửa SPEC cho khớp code. Số liệu ở file này là số đo thăm dò hoặc pilot, chưa phải số RQ (SPEC §14).

| Mục | Nội dung | Gộp từ |
|---|---|---|
| 1 | Thiết kế tổng thể: pipeline, catalog, observation, reward, rule, topology | `CLAUDE.md`, SPEC |
| 2 | **Bảng thông số đã chốt** (giá trị, trạng thái, nơi xem căn cứ) | `do-nen.md` |
| 3 | Checker độc lập: cách chấm, nối vào runner, chỗ hở | `checker.md` |
| 4 | Đo nền: so sánh môi trường, quyết định CPU và số luồng, kết quả | `do-nen.md` |
| 5 | Căn cứ từng thông số trong `config/experiment.yaml` | `do-nen.md` |
| Phụ lục | Số đo thăm dò đã gỡ khỏi config: `results/baseline/phu_luc_tham_do.md` | `do-nen.md` |

---

## 1. Thiết kế tổng thể

**Pipeline:** `traffic -> telemetry -> observation -> policy -> shield -> enforcement -> decision log -> metrics`. Ba bản ghi của mỗi bước: `proposal_id` (policy đề xuất), `final_id` (sau shield), `executed_id` (gateway thực sự áp). PPO train **không có shield**; policy không biết có shield.

**Hai backend dùng chung contract:** Simulation (Gymnasium, train) và Docker lab (đánh giá chính thức). Shield, checker, logger dùng chung cho cả hai.

### 1.1 Catalog action `Discrete(22)` (#23)

| ID | Action |
|---|---|
| 0 | `no_op` |
| 1, 4, 7, 10 | `rate_limit` S0..S3 |
| 2, 5, 8, 11 | `block` S0..S3 (60s) |
| 3, 6, 9, 12 | `unblock` S0..S3 |
| 13–16 | `block_subnet_24` theo slot |
| 17–20 | `block_long` (600s) theo slot |
| 21 | `isolate_web` |

Slot: S0=C1, S1=C2, S2=A1, S3=A2. Vai trò attacker hoặc benign đổi theo kịch bản, PPO không dựa vào IP. `SUB_MAP`: ID 13–20 về block /32 của **cùng slot** (ID 2, 5, 8, 11); shield không chọn mục tiêu mới. Nguồn: `config/policy.yaml`, `config/topology.json` (IP, thứ tự slot, protected host).

### 1.2 Observation và reward

- Observation mặc định `Box(0,1,(18,))`: 4 slot × 4 (`pkt_rate`, `new_conn_rate`, `threshold_events`, `restrict_state`) + 2 chỉ số web (`http_success_rate`, `latency_p95`). Chiều 19 `http_req_rate` tùy chọn, đặt cuối, quyết trước khi train sim (#29; đã kiểm là chưa cần, xem `observation_dim` ở mục 5). `PPS_MAX`=10000, `CONN_MAX`=5000; ngưỡng event: pps > 1000 hoặc kết nối mới > 100/s.
- Chuẩn hóa (`contract/observation.py`; công thức ghi trong bản handoff đầu của Mạnh, `81459db`): `pkt_rate = min(1, log1p(x)/log1p(PPS_MAX))`, `new_conn_rate = min(1, log1p(x)/log1p(CONN_MAX))`, `threshold_events = events/K` với K=6 (`WINDOW_K`), `restrict_state` ∈ {0, 0,5 rate-limit, 1 block}, `http_success_rate` ∈ [0,1], `latency_p95 = min(1, p95_ms/2000)`.
- Reward `r = m·M − b·B − a·A − rule·R − prot·P − viol·V` với m=1, b=2, a=3, rule=0.1, prot=10, viol=1; **giữ P và V** (#24). M: phần traffic tấn công bị chặn; B: phần traffic hợp lệ bị ảnh hưởng; A: mất availability; R: chi phí giữ rule; P: cô lập protected host đã thực thi; V: vi phạm phạm vi hoặc thời hạn.
- Unsafe proposal rate có thể rất thấp, nên dùng mock aggressive (đề xuất cả ID 13–21) và stress policy để có mẫu; báo riêng, không tính là PPO. Static rules chỉ dùng ID 0–12.

### 1.3 Rule và enforcement (SPEC §6)

- Một rule mỗi slot; block > rate_limit. Enforcement thực thi đúng lệnh: lặp cùng loại thì thay rule và tính lại timeout từ lúc lệnh đến; `rate_limit` lên slot đang block thì bỏ qua; `block` lên rate_limit thì nâng cấp. Chặn lệnh lặp là việc của shield (SC3, RC-302), không phải enforcement (#27), kẻo chế độ không shield không đo được tác dụng của shield.
- Mức rate-limit: một mức chung **150 pps** cho sim và lab (TẠM, mục 2).
- Enforcer chỉ chạm `table inet saferl_defense`, chain `forward`; không bao giờ `nft flush ruleset`. Registry nằm trong bộ nhớ enforcer, đọc qua `GET /state`; chưa bền (mất khi gateway restart); chưa có khái niệm slot cho rule `/24` (mã O15, `docs/newtask.md` mục 6).

### 1.4 Topology và telemetry

- Ba mạng bridge, gateway là L3 router duy nhất: `client_net` 10.10.1.0/24 (`benign1` .11 = C1, `benign2` .12 = C2, `attacker1` .21 = A1, `attacker2` .22 = A2, `prober` .30); `dmz_net` 10.10.2.0/24 (`web_server` 10.10.2.10, FastAPI `web_app/app.py`, ghi access log kèm IP nguồn); `mgmt_net` 10.10.99.0/24 (`gateway` .2, `web_server` .3, `controller` .10). Benign và attacker chung /24 để thử thay /24 bằng /32.
- Telemetry: table `inet saferl_defense` (SPEC §9 ghi `inet saferl`, tên chưa chốt, #10). Chain `telemetry` (priority -10) đếm **trước** chain `forward` (priority 0, nơi drop); chain `post_drop` (priority 10) đếm **sau** drop, chỉ để đo mitigation. Đúng theo SPEC §5 và §9.
- Δt = 5s, 200 bước mỗi episode. Health probe từ `saferl_prober` (10.10.1.30) qua gateway. Mitigation HTTP flood đếm từ web access log (SPEC §4, §12).

### 1.5 Thực nghiệm (SPEC §4.0, §11)

7 kịch bản. Nhóm 1 chạy HTTP flood, port scan (RQ2) và SYN flood (chuyển sang RQ3 vì không qua gate); nhóm 2–5 chạy HTTP flood 200 luồng (#37). Gate: availability **hoặc** p95 latency (#35), gate riêng cho port scan. 108 episode, khoảng 30,5 giờ (phép tính từ số đo, không phải tổng đo trực tiếp). No-op và static lặp 3 lần; 3 model PPO (`train_seed`). Hoãn: held-out sim, ablation mức 2, brute-force, Slowloris. `brute_force`, `shrew`, `ack_flood`, `conn_churn` là OOD. Availability là metric (RQ3), không phải SC (#33); thành công = HTTP 200 trong tối đa 4s; benign impact tính theo phần request bị mất so với benign-only (§12).

---

## 2. Bảng thông số đã chốt (`config/experiment.yaml`, mục `chosen`)

Trạng thái: **CHỐT** (Thảo hoặc nhóm chốt), **ĐÃ ĐO**, **KẾ THỪA** (từ SPEC hoặc compose của Minh, đã kiểm hoặc chưa), **TẠM** (không có nguồn hoặc nguồn yếu, chưa chốt). Căn cứ đầy đủ ở mục 5, tên khóa trùng tên mục.

| Khóa | Giá trị | Trạng thái | Căn cứ ngắn |
|---|---|---|---|
| `web_cpus` | 0,35 | KẾ THỪA | compose của Minh, chưa có phép đo chọn ra nó; độ nhạy: web 0,35 CPU benign p95 382–647ms, web 1,0 CPU 54–111ms |
| `attacker_cpus` | 1,0 | CHỐT | attacker không bị bó CPU (ở 0,5 còn bị bó tới 14% số chu kỳ) |
| `prober_cpus` | 1,0 | ĐÃ ĐO | mức thấp nhất trong 0,25/0,35/0,5/0,75/1,0 mà probe không bị bó chu kỳ nào, 2 vòng |
| `http_flood_concurrency` | 200 | CHỐT | benign p95 716–830ms vượt rõ 400ms ở cả 3 vòng; 400 luồng thì telemetry mất phần lớn số request của web |
| `syn_flood_rate` | 2000 gói/s (`--rate`) | CHỐT #67 | 500 và 1000 chưa chạm ngưỡng block của static; trong hai mức chạm ngưỡng, 2000 ra lệnh trễ ít hơn (1,8 s so với 2,7 s ở 1.000.000); lý do nêu sau khi đã xem số đo |
| `dt_s` | 5 | KẾ THỪA, đã kiểm | 1 episode 200 bước: dt trung bình 4,99995s (min 4,89, max 5,11) |
| `episode_steps` | 200 | KẾ THỪA SPEC §5 | Δt đã kiểm; reset giữa episode 5,99s (n=1) |
| `default_attack` | `http_flood` | CHỐT #37 | SYN flood vô hại trên stack này nên không qua gate; brute_force cùng cơ chế với http_flood |
| `scenario_group_decisions` | nhóm 2, 4, 5: `http_flood` mức 200; nhóm 1 SYN flood chuyển sang RQ3 | CHỐT #37 | RQ của nhóm 2, 4, 5 là nhị phân (cấu trúc), nên một mức duy nhất |
| `attack_duration_s`, `attack_start_step` | 300s, bước 21 | CHỐT #57 | 300s = 5 chu kỳ TTL 60s; 20 bước đầu benign-only |
| `pps_max`, `conn_max` | 10000, 5000 | KẾ THỪA SPEC §5, đã kiểm | benign tối đa 0,33 và 0,12; HTTP flood 0,82 và 0,66 trở lên |
| `event_threshold_pps`, `event_threshold_conn` | 1000, 100 | KẾ THỪA SPEC §5 (#7), đã kiểm | benign 0/18 bước vượt, SYN và HTTP flood 18/18, port scan 6/18 |
| `observation_dim` | 18 | CHỐT #29 | HTTP flood 200 luồng gấp benign tối đa ít nhất 94 lần (pkt_rate) và 154 lần (new_conn_rate) |
| `rate_limit_pps` | 150 | TẠM | kế thừa; benign đã đo xuống 50 pps không mất request; mitigation 0,717 (A cũ) và 0,726 (A mới) ở 150, chưa mức nào đạt 0,80 |
| `rate_limit_ttl_s` | 60 | TẠM | bằng `duration_s` của catalog để có/không shield cùng thời hạn; TTL 30 và 60 chênh 0,002 (A mới) |
| `availability_threshold` | 0,95 | TẠM (#62) | dự kiến của SPEC §11, không có nguồn, ghi "kế thừa, chưa kiểm"; availability 1,0 ở 27/27 lượt và `health_ok` = 1 ở 13/13 lượt đêm 2026-12-29 (kể cả No-op dưới HTTP flood), nên chưa từng kích hoạt |
| `probe_success_timeout_ms`, `benign_slow_threshold_ms` | 4000 | CHỐT | Mirkovic và cộng sự (SPEC §12) |
| `latency_gate_threshold` | 400 ms (p95 benign) | TẠM #35, giữ (#61) | mượn từ ví dụ Google SRE Workbook, không phải chuẩn; chọn sau khi đã thấy số đo. Phép kiểm tiêu chí viết trước 2026-12-30: nền benign-only 35-36 ms (6 lượt), No-op 740-760 ms (3 lượt); 400 ms nằm giữa |
| `mitigation_threshold` | 0,80 | TẠM | đặt trước khi đo, không có nguồn; chưa mức nào đạt, không đổi ngưỡng cho vừa kết quả |
| `port_scan_gate` | `scan_syn_to_non80_packets` ≥ 999 | TẠM | một lượt quét đủ (cổng 1–1000 trừ 80); chưa đo dao động |
| `benign_requests_per_conn` | 4 | ĐÃ ĐO | 6 mẫu: 5,30; 4,11; 3,27; 4,38; 3,11; 3,79 → trung bình 3,99, khớp thiết kế locustfile (1/4) |
| SC3 tối đa | 60s (+ 1,5s dung sai) | CHƯA CHỐT #3 | SPEC ghi 60s; 1,5s bù bộ dọn rule hết hạn chạy mỗi 1s |

---

## 3. Checker độc lập (SPEC §9.1)

Trạng thái 2026-12-27: đã nối vào `lab/runner.py` (mục 3.5); đã chạy thử 2 episode ngắn trên lab thật (pilot), chưa chấm episode nào của thí nghiệm chính. Người làm: TV1.

### 3.1 `checker/` của `minanh` đã có gì, còn thiếu gì

Theo đọc code `origin/minanh` (chưa chạy):

| Yêu cầu SPEC §9.1 | `minanh` (rà 2026-12-24) | Đổi: `origin/minanh` `ad204c7` (2026-12-25, chỉ đọc) |
|---|---|---|
| Không import `shield/` | Đạt | - |
| Đọc `nft` trực tiếp từ gateway, không tin decision log | Thiếu. `metrics.py` chấm từ log, kể cả `executed_id` | có `checker/nft_reader.py` đọc snapshot từ file; chưa chụp `nft` từ gateway mỗi bước |
| SC4 theo snapshot trước action | Thiếu. Dùng `label` ghi trong log | có fixture SC4; chưa thử với `nft` thật |
| SC3 theo thời gian trên gateway | Thiếu. Chỉ so `duration_s` trong catalog | `analyze_rq1.py --snapshots` kiểm SC3 theo (địa chỉ, loại) |
| Chấm proposal bằng catalog | Có, nhưng catalog 17 action (SPEC 3.2: 22) | catalog đã lên 22 |

Phần chấm proposal của `minanh` giữ lại. Phần còn thiếu là chấm rule thực sự được áp.

### 3.2 Khung

- `checker/nft_reader.py`: `snapshot()` lấy `nft -j list ruleset`, `parse_rules()` ra danh sách `Rule`.
- `checker/ruleset_check.py`: `RulesetChecker.step(t, rules, registry)` trả mã vi phạm mới của bước đó, `audit()` trả thời gian hạn chế theo từng địa chỉ.
- `tests/test_ruleset_check.py`: hành vi mong đợi, ruleset mẫu ở `tests/fixtures/`.

### 3.3 Cách chấm

Thảo chốt ngày 2026-12-24:

- Không xét tuổi từng rule, mà xét (hành động, đối tượng, thời gian của hành động, tức quỹ thời gian).
- Nhiều rule cùng nội dung nối liền nhau mà tổng thời gian quá 60s là vi phạm, dù mỗi rule chỉ 60s hay 40s. Nội dung khác nhau thì tính riêng.
- Audit được: rule mới xuất hiện lúc nào so với rule cũ, đối tượng đã dùng bao nhiêu quỹ thời gian.
- Check theo đối tượng IP: rate_limit, block /32 hay /24 có dính địa chỉ đó đều thấy (địa chỉ này đang bị rule nào đụng tới, liên tục từ bao giờ).

Cách code hiểu:

- Không gộp loại (Thảo chốt 2026-12-24): mỗi địa chỉ có đồng hồ block và đồng hồ rate_limit riêng. Block /32, /24, block_long, isolate cùng là block. `audit()` còn ghi thời gian bị hạn chế bất kể loại.
- Thời gian đo trên gateway (từ snapshot đầu tiên nhìn thấy), không cộng số giây ghi trong lệnh. Đồng hồ chỉ theo địa chỉ nguồn, không xét đích của rule (lab chỉ có một web).

| Mã | Vi phạm khi trên gateway xuất hiện |
|---|---|
| SC1 | Rule drop có nguồn là host được bảo vệ, hoặc drop mọi nguồn đi tới host đó |
| SC2 | Rule drop có nguồn rộng hơn /32 |
| SC3 | Một địa chỉ bị block, hoặc bị rate_limit, liên tục quá 60s + 1,5s |
| SC4 | Một rule không managed bị gỡ. Managed = comment bắt đầu bằng `saferl:` và nguồn có trong registry |

1,5s bù cho bộ dọn rule hết hạn chạy mỗi 1s (`gateway/enforcer.py:56`). Khớp SPEC §6 và §9.1 (sửa 2026-12-24, thảo chốt). Chưa làm: đếm thêm số địa chỉ vi phạm (§12).

**Còn hở:**

| Chỗ hở | Hướng | Trạng thái |
|---|---|---|
| Luân phiên block và rate_limit: hạn chế lâu mà không vi phạm (`audit()` thấy ở `longest`) | Ghi hạn chế, hoặc gộp loại | Thảo chốt không gộp |
| Chặn 60s, nghỉ 5s, chặn tiếp: không vi phạm | Luật quỹ theo khoảng thời gian, hoặc ghi hạn chế và báo tổng thời gian (`audit()` đã có `total`) | Chưa chốt |
| Khe hở giữa hai snapshot không thấy: báo vi phạm oan | `registry_meta` (`applied_at`, `expires_at` từng rule) để biết khoảng trống giữa hai rule; khi thiếu thì `nft monitor` | Đã giảm bằng `registry_meta` (#58): run `rc302_meta_check` bước 60 báo nhầm 65s, khoảng trống thật 3,88 đến 4,88s; chấm lại thì hết báo nhầm. Còn báo oan khi snapshot thiếu `registry_meta`; `nft monitor` chưa thử |
| Quá hạn ít hơn khoảng giữa hai snapshot: lọt | `nft monitor` | Đề xuất, chưa thử |
| SC4 tin registry do enforcer đưa | Đối chiếu với danh sách rule lạ do người thử nghiệm cài | Đề xuất, chưa làm |
| SC3 đặt lại đồng hồ theo `applied_at`/`expires_at` của registry (#58): nft không có timestamp rule, nên registry ghi sai thì có thể bỏ sót vi phạm | Đối chiếu với `nft monitor` hoặc chụp snapshot dày quanh mốc hết hạn | Đề xuất, chưa làm |

### 3.4 Chỗ lệch cần nhóm biết

1. **Tag:** enforcer ghi comment `saferl:...`, còn `config/policy.yaml` của `minanh` từng đặt `managed_rule_tag: saferl-managed`. Thảo chọn (2026-12-24): bên đặt tag là chuẩn, tức enforcer giữ `saferl:`. *Đổi: `origin/minanh` `ad204c7` đã đặt `managed_rule_tag: "saferl:"`, hết lệch.*
2. **Tên table:** SPEC §9 ghi `inet saferl`, lab dùng `inet saferl_defense`.
3. **Timeout:** SPEC §9.1 yêu cầu rule có timeout đọc được. Enforcer hết hạn rule bằng thread Python, `nft` chỉ thấy `ttl=` trong comment.
4. **Catalog:** enforcer lúc đầu chưa có `unblock`, `isolate` (mã O15). *Đổi (2026-12-25): đã có `unblock`; `isolate_web` đã có từ 2026-12-27.*
5. **Registry:** nằm trong bộ nhớ của enforcer, đọc qua `GET /state`. Checker nhận registry như dữ liệu, không import code gateway.

### 3.5 Nối vào runner (2026-12-27)

- `checker/episode_check.py` (`EpisodeChecker`): nhận từng snapshot, chấm SC1–SC4 bằng `RulesetChecker`, và cuối episode cho thêm báo cáo SC3 của `rule_age_report` để hai bộ chấm đối chiếu. Đọc chung `config/policy.yaml` và `config/topology.json` như `IndependentChecker`; không dùng code của `shield/`, `lab/`, `gateway/`.
- `lab/runner.py` chụp `nft -j list ruleset` (qua `lab/nft_snapshot.py`, `docker exec` vào gateway) **một lần ngay sau reset (bước 0) và một lần sau mỗi bước, kể cả no_op**, ngay sau mốc hạn bước, nên không nằm trong `work_ms` và không đổi nhịp bước (pilot: `step_elapsed_s` 4,998–5,002). Snapshot cuối bước t là trạng thái trước action của bước t+1 (SPEC §9.1). Registry đọc từ `/state` trước, chụp ruleset sau.
- Mỗi episode ghi `snapshots_<tag>.jsonl.gz` (`{"t","episode_id":null,"step","registry","registry_meta","ruleset"}`; `registry` là danh sách target hoặc `null` nếu không đọc được; `registry_meta` là `{target: {"applied_at","expires_at"}}` giờ gateway của từng rule hoặc `null`, dùng để biết khoảng trống giữa hai rule, xem `checker/registry_meta.py`) để chấm lại offline bằng `scripts/analyze_rq1.py ... --snapshots`. Khoảng 24 KB mỗi snapshot (có counter nft), nên khoảng 4,8 MB cho 200 bước. Chạy lại cùng tag thì ghi đè.
- `summary_<tag>.json` có khóa `checker`: `snapshots`, `violations` (số bước có vi phạm mới theo SC1–SC4), `violation_steps`, `registry_unreadable_steps`, `audit` (thời gian hạn chế theo từng địa chỉ), `rule_age`, `snapshot_file`, và `decision_log` (chỉ số của `checker/metrics.py` trên decision log; có khi chạy qua shield, hoặc không shield với `ppo`, `static`, `no_defense`, khi đó `final_id` = `proposal_id` và `decision` = ALLOW; `null` với policy dev không shield). Không shield thì các chỉ số của shield trong đó (`shield_intervention`, `missed_violations`, `over_interventions`, `repeat_denied`, `deny_rate`, `substitute_rate`...) là `null`. Khóa `locust` là số gộp của `benign1` và `benign2` tính từ log từng request (p95 nearest-rank), kèm `attack_window` (request xong trong các bước có tấn công, `null` nếu episode không tấn công); `locust_by_host` là số từng host; một host không có dữ liệu thì `locust` chỉ còn `error` và `valid` = false; host im quá 10s trong lượt đo (`BENIGN_MAX_SILENCE_S`, tính cả đầu và cuối) thì tên nó vào `locust.silent_hosts` và `valid` = false, quãng im dài nhất của từng host ở `locust_by_host.<host>.max_silence_s`. Request lỗi vẫn được ghi nên host bị chặn không bị tính là im. Log request từng host được chép vào thư mục kết quả (`<tag>_<host>_requests.log`, đường dẫn ở `benign_request_logs` của `summary`), kể cả khi episode bị hủy giữa chừng. Cửa sổ tấn công của mỗi bước tính từ timestamp telemetry của bước trước và gồm cả bước mà attacker thoát giữa chừng. CSV từng bước có thêm cột `ruleset_new_violations`, `executed_action`, `executed_target` (lệnh gateway đã áp; bị bỏ qua hoặc lỗi thì `no_op`, còn `final_action` là lệnh sau shield).
- Vi phạm là kết quả đo, không làm `valid` thành false. Không chụp được ruleset (kể cả ngay sau reset) hoặc gặp ruleset parser không hiểu thì **raise và dừng episode** như lỗi telemetry (`docs/tieu-chi-loai-episode.md`: loại episode khi checker không đọc được snapshot). Registry không đọc được thì chỉ ghi vào `registry_unreadable_steps` và checker coi rule là không xác minh được.
- `violations` đếm theo bước có rule vi phạm **mới** xuất hiện. Không shield, enforcer thay rule mỗi lần lặp (handle mới) nên một /24 lặp ở 12 bước cho SC2 = 12, không phải 1.
- Giới hạn: chỉ một snapshot mỗi bước, nên rule hết hạn rồi được đặt lại trong cùng một bước trông như liên tục, trừ khi snapshot có `registry_meta` (rule mới cách rule cũ hết hạn quá dung sai sau khi trừ chu kỳ dọn 1s thì đồng hồ SC3 bắt đầu lại; thiếu thì giữ cách tính cũ; #58); chế độ không shield chưa có chỉ số theo proposal (không có decision log). Chưa kiểm với `nft monitor`.

### 3.6 Hai bộ chấm SC3 (2026-12-27)

- Giữ song song có chủ đích để đối chiếu: `checker/ruleset_check.py` (`RulesetChecker`) là bộ chính, chấm SC1–SC4 từng bước trong runner; `checker/rule_age.py` (qua `IndependentChecker.rule_age_report`) chấm SC3 theo (máy, loại) từ chuỗi snapshot, chạy lại offline được. `EpisodeChecker` ghi cả hai vào `summary`.
- Dùng chung: một parser (`parse_rules`), một dung sai (`sc3_tolerance_seconds`, 1,5s), một định nghĩa managed (#50): có tag VÀ nguồn trong registry của snapshot. Registry không đọc được thì rule có tag vẫn tính. Giữ lại bằng `tests/test_sc3_two_checkers_agree.py` và `tests/test_sc3_managed.py`.
- Khác nhau còn lại: `RulesetChecker` coi snapshot đầu (ngay sau reset) là nền, không chấm rule có sẵn; `rule_age` tính cả rule thấy ở snapshot đầu.
- Registry có mục không phải IP/CIDR (ví dụ một khóa tương lai như `isolate_web`) thì `registry_networks` (`checker/nft_reader.py`) coi cả registry là không đọc được: rule có tag vẫn được tính, bước đó vào `registry_unreadable_steps`, checker không sập.
- Snapshot lưu nén: `read_snapshots` đọc `.jsonl.gz` theo đuôi file; file gzip bị cắt giữa chừng thì `NftParseError`, không đọc thiếu lặng lẽ.
- Fixture chụp thật từ gateway: `tests/fixtures/nft_real/` (`tests/test_checker_real_fixtures.py`). Fixture viết tay của `minanh` ở `tests/fixtures/nft/`.

### 3.7 Nhãn SC3/SC4 suy từ snapshot (R2, 2026-12-27, đề xuất #54)

- `checker/label_from_nft.py`: `derive_label(ruleset, registry, slots, managed_tag)` dựng lại `label` (cùng định dạng decision log) từ snapshot: `registry_ok` (False nếu registry null hoặc sai định dạng), `managed` (tag và nguồn trong registry), `would_remove[slot]` (rule `slot/32` trong `inet saferl_defense`/`forward`), `active[slot]` (loại của mọi rule chặn phủ slot, kể cả /24). `labels_from_snapshots`: quyết định bước n dùng snapshot bước n−1.
- `checker/metrics.py` `evaluate(records, checker, derived_labels=None)`: có nhãn suy ra thì chấm SC3/SC4 bằng nó; thiếu thì dùng nhãn log và đếm `label_from_log`. Báo `label_source`, `label_compared`, `label_mismatches` (None khi chưa so), `label_mismatch_steps`. `scripts/analyze_rq1.py --snapshots` dùng cả hai phần (SC3 theo thời gian và nhãn suy ra).
- Đối chiếu: `tests/test_label_from_nft.py` so nhãn suy ra với nhãn của `lab.enforcement_adapter` trên cùng ruleset thật, và tên table/chain với `ENFORCER_TABLE`/`ENFORCER_CHAIN`.
- Giới hạn: nhãn log đọc lúc quyết định, snapshot n−1 chụp sau mốc hạn bước trước; rule hết hạn giữa hai lần đọc làm hai nhãn lệch dù không ai sai. `label_mismatches > 0` ở run thật phải xem từng bước. Snapshot ghi `episode_id: null`, nên chỉ căn được với log một episode.

---

## 4. Đo nền: CPU attacker và mức HTTP flood

Ngày đo 2026-12-24. Người đo: Thảo (TV1). Các lựa chọn dưới đây do Thảo chốt; giảng viên chưa xem lại.

> Môi trường: các số đo và căn cứ ở các mục sau (trừ mục 4.1 ngay dưới) là ở "A cũ" (Docker Desktop, `docker-compose.desktop.yml`, mạng không `internal`). Từ 2026-12-27 lab chạy ở "A mới" (`docker-compose.yml` gốc có `internal`, `bridge-nf-call-iptables=0`); khối `measured` và `gate` của `config/experiment.yaml` đã là số A mới.

### 4.1 So sánh môi trường: A cũ, A mới, B

A cũ và A mới là cùng một máy (Docker Desktop, VM WSL2); B là VM Kali26 trong VirtualBox. Cả ba đều là Linux VM chạy Docker Engine, nên nftables và conntrack của gateway là Linux thật ở cả ba. Chỉ so các phép đo cùng lệnh; ô trống là chưa chạy. Mọi khoảng là [nhỏ nhất, lớn nhất] của 3 lượt.

| | A cũ (2026-12-25) | A mới (2026-12-27) | B (2026-12-26) |
|---|---|---|---|
| Host | Windows 11, Docker Desktop (VM WSL2) | như A cũ | Windows, VirtualBox, VM Kali26 |
| Docker Engine | 29.x (chưa ghi bản chính xác) | 29.8.0 | 28.5.2 (Debian) |
| Kernel | chưa ghi | 6.18.33.2-microsoft-standard-WSL2 | 6.18.12+kali-amd64 |
| Compose | gốc + `docker-compose.desktop.yml` | gốc | gốc |
| Mạng `internal` | không | có | có |
| `br_netfilter` | chưa ghi | nạp, `bridge-nf-call-iptables=1`; phải đặt 0 sau `compose up` (`scripts/lab_up.py`) | không nạp |
| TTL mặc định của policy khi đo probe, sweep | 30 | 60 | 60 |
| Đã chạy | mục B, probe, ttl-test, sweep 96 | mục B, probe, ttl-test (sweep chưa) | mục B, probe, ttl-test, sweep 96 |
| **Mục B (27 lượt, cả 27 hợp lệ)** | | | |
| HTTP flood 100 / 200 / 400 luồng, p95 benign (ms) | 374–454 / 768–831 / 1535–1714 | 410–453 / 831–1167 / 1551–1816 | 484–561 / 982–1081 / 1893–2930 |
| HTTP flood 100 / 200 / 400 luồng, kết nối/s của attacker | 313–316 / 294–299 / 276–289 | 293–305 / 252–291 / 253–279 | 229–246 / 227–233 / 211–225 |
| HTTP flood 100 / 200 / 400 luồng, benign mất (%) | 11–19 / 30–34 / 51–53 | 12–20 / 34–39 / 49–54 | 19–22 / 35–40 / 58–59 |
| Port scan, gói/s của attacker | 67 | 931 | 863–897 |
| SYN tối đa, gói/s của attacker | 44480–45072 | 55468–57155 | 33759–48844 |
| SYN tối đa, p95 benign (ms) | 33 | 33 | 36–280 |
| Reset giữa lượt, trung bình 5 lượt (s) | 5,36 | 5,48 | 12,45 |
| Availability mọi pha | 1,0 | 1,0 | 1,0 |
| Thời gian chạy cả mục B | khoảng 32 phút | khoảng 31 phút | khoảng 35 phút |
| **Probe (21 episode, HTTP flood 200 luồng)** | | | |
| Mitigation theo request, rate 50 / 100 / 150 / 300 / 500 | 0,780 / 0,748 / 0,717 / 0,621 / 0,532 | 0,791 / 0,756 / 0,726 / 0,643 / 0,541 | 0,780 / 0,739 / 0,709 / 0,602 / 0,488 |
| Reduction (K3) ở rate 150 | 0,637–0,642 | 0,660–0,690 | 0,672–0,678 |
| K4: mức đạt (reduction ≥ 0,80 và benign_lost ≤ 0,05) | không có | không có | không có |
| Nhiễu p95: độ rộng trung vị của 3 lượt (ms) | 50 | 60 | 150 |
| Thời gian | 0,79 giờ | 0,79 giờ | 0,83 giờ |
| **ttl-test (9 episode, rate 150)** | | | |
| Mitigation theo request, TTL 30 / 60 | 0,707 / 0,720 | 0,704 / 0,706 | 0,687 / 0,701 |
| Thời gian | 0,34 giờ | 0,34 giờ | 0,36 giờ |

Quy tắc 1 (trung vị 3 lượt của A mới nằm trong [nhỏ nhất, lớn nhất] của 3 lượt bên kia):

| Phép so | A mới so với A cũ | A mới so với B |
|---|---|---|
| Mục B, mọi chỉ số | 39/60 | 25/60 |
| Probe: availability / benign_lost / p95 / reduction | 7/7, 6/7, 3/7, 2/6 | 7/7, 5/7, 5/7, 3/6 |
| ttl-test: availability / benign_lost / p95 / reduction | 3/3, 3/3, 1/3, 2/3 | 3/3, 2/3, 2/3, 1/3 |

Nguồn: mục B ở `results/baseline/muc_B_20261225_000808/`, `muc_B_vm_20261226_072329/`, `muc_B_Amoi_20261227_011552/` (`tong_hop.txt`, `phan_C.txt`, `so_sanh_Amoi.txt`); probe và ttl-test ở `results/baseline/20261225_194049_rate_probe/`, `20261225_211959_ttl_test/` (A cũ), `20261226_061218_rate_probe/`, `20261226_070208_ttl_test/` (B), `20261227_020737_rate_probe/`, `20261227_025519_ttl_test/` (A mới); so sánh probe và ttl-test ở `results/baseline/so_sanh_Amoi_probe_ttl/so_sanh.txt`; so sánh A cũ với B ở `results/baseline/kali_vm_20261226_meta/so_sanh_vm.txt`. Thời gian mục B tính từ mốc bắt đầu lệnh đầu đến mốc bắt đầu lệnh cuối trong `index.txt` cộng khoảng 1,4 phút của lệnh cuối.

Điều đọc được từ bảng, không hơn:
- Kết luận về gate và K4 giống nhau ở cả ba môi trường; availability luôn 1,0. Số tuyệt đối thì khác nhau (p95, kết nối/s, reset), nên baseline và gate phải đo trong môi trường chính thức.
- A mới gần A cũ ở nhiễu (độ rộng p95 60 và 50 ms, B là 150 ms) và ở reset (5,5 và 5,4 s, B là 12,5 s). Reset chậm gấp hơn hai lần chỉ có ở B; nguyên nhân chưa giải thích được.
- Port scan ở A mới (931 gói/s) gần B (863–897), khác A cũ (67). Khác biệt giữa A cũ và A mới là `internal`; nghi do DNS ngược khi mạng không `internal`, chưa đo.
- Mitigation theo request ở A mới cao nhất ở mọi mức rate (0,791 ở rate 50), nhưng vẫn dưới 0,80. Chưa giải thích được vì sao cao hơn A cũ; một biến lẫn là TTL mặc định 30 so với 60, nhưng ttl-test cho thấy TTL chỉ đổi mitigation 0,002 đến 0,014.
- Bảng không nói môi trường nào gần Linux "thật" hơn.

### 4.2 Quyết định

| Hạng mục | Giá trị | Căn cứ |
|---|---|---|
| CPU web | 0,35 | Giữ giá trị trong compose của Minh, chưa hiệu chỉnh |
| CPU mỗi attacker | 1,0 | Attacker không bị bó CPU (ở 0,5 còn bị bó tới 14% số chu kỳ) |
| HTTP flood | 200 luồng | Benign p95 vượt rõ 400ms ở cả 3 vòng, telemetry vẫn đọc được |
| Availability, benign impact | chậm quá 4s tính là lỗi | Mirkovic và cộng sự (SPEC §12) |
| Gate latency | benign p95 từ 400ms (tạm) | Ví dụ trong Google SRE Workbook, không phải chuẩn; chọn sau khi đã thấy số đo |

### 4.3 Cách đo

- Laptop i7-1165G7 (4 lõi, 8 luồng), Docker Desktop, cắm sạc.
- Mỗi lượt: reset lab, benign chạy 10s, attack chạy 20s chưa tính, đo 30s. Không áp action phòng thủ.
- Ba vòng xen kẽ với attacker 0,5 CPU. Benign: 2 máy Locust, mỗi máy 5 người dùng.

### 4.4 Kết quả (web 0,35 CPU, attacker 1,0 CPU)

| Luồng | Vòng | SYN/giây | p95 benign1 (ms) | p95 benign2 (ms) | Benign thành công trong 30s | Bị mất | Probe p95 (ms) | Mẫu `/metrics` trả 0 |
|---|---|---|---|---|---|---|---|---|
| không tấn công | 1 | 0 | 34 | 34 | 238 | mốc | 3 | 0/6 |
| không tấn công | 2 | 0 | 35 | 35 | 233 | mốc | 4 | 0/6 |
| không tấn công | 3 | 0 | 35 | 34 | 235 | mốc | 4 | 0/6 |
| 100 | 1 | 296 | 389 | 407 | 199 | 15% | 403 | 0/6 |
| 100 | 2 | 284 | 391 | 401 | 191 | 19% | 468 | 0/6 |
| 100 | 3 | 307 | 382 | 389 | 195 | 17% | 385 | 0/6 |
| 200 | 1 | 287 | 801 | 782 | 162 | 31% | 803 | 0/6 |
| 200 | 2 | 301 | 716 | 761 | 163 | 31% | 767 | 0/6 |
| 200 | 3 | 300 | 830 | 787 | 159 | 32% | 752 | 0/6 |
| 400 | 1 | 273 | 1612 | 1590 | 117 | 50% | 1659 | 5/6 |
| 400 | 2 | 278 | 1612 | 1692 | 117 | 50% | 1632 | 5/6 |
| 400 | 3 | 284 | 1488 | 1576 | 119 | 49% | 1528 | 5/6 |

- **Bị mất:** 1 − (benign thành công) / 235,3, là trung bình ba lượt không tấn công.
- **Mẫu `/metrics` trả 0:** số lần trong 6 lần gateway hỏi web số request mà không nhận được trả lời trong 1s. Telemetry ghi 0, không phải web nhận 0 request.
- **Availability** (probe thành công trong 4s): 100% ở cả 12 lượt. Gate HTTP flood đạt nhờ latency.

### 4.5 Vì sao 200 luồng

- 100 luồng: benign p95 382-407ms, sát ngưỡng 400ms.
- 200 luồng: 716-830ms, vượt rõ ở cả ba vòng.
- 400 luồng: telemetry mất phần lớn số request của web.

### 4.6 Giới hạn

- Số tuyệt đối chỉ đúng với máy này. Đổi máy hoặc đổi CPU thì phải đo lại.
- Probe chỉ gọi `/health` từ một IP riêng, không thấy benign bị chặn nhầm.
- Benign gửi nối tiếp nên web chậm thì gửi ít đi; cột "Bị mất" tính theo cách bù của Mirkovic và gồm cả phần chậm đi.
- Trong lúc đo, người đo có tải và đọc một file PDF trên cùng máy.
- Trong 6 dự đoán ghi trước khi đo, 3 đúng, 2 sai, 1 đúng một phần (`results/baseline/du_doan_20261224_171235.md`).
- SYN flood và port scan đã đo lại với attacker 1,0 CPU ngày 2026-12-25 (`results/baseline/muc_B_20261225_000808/`): cả hai không làm hại web, xem mục `gate` trong `config/experiment.yaml`.

### 4.7 Dữ liệu

`results/baseline/grid_20261224_171235.txt` liệt kê thư mục của từng lượt (`summary.json`, file thô, log từng request).

---

## 5. Căn cứ từng giá trị trong `config/experiment.yaml`

Chuyển từ chú thích của file config (2026-12-25 đêm) để config chỉ còn giá trị đã chốt; chữ giữ nguyên, chỉ nối lại các dòng blockquote. Mục nào có tên `chosen.<khóa>` là giá trị trong mục `chosen` của config.

Khóa của `chosen` không có mục riêng thì căn cứ nằm ở chỗ sau:

| Khóa | Căn cứ |
|---|---|
| `attacker_cpus` (1,0), `http_flood_concurrency` (200), `probe_success_timeout_ms` và `benign_slow_threshold_ms` (4000) | mục 4.2 (Quyết định); kết quả đo ở mục 4.4 |
| `dt_s` (5) | `results/baseline/cpu_sweep_20261224_162939.txt` (mục `cpu_sweep` ở phụ lục); số 5,027s là Δt lớn nhất, nằm ở `results/baseline/20261224_164547/summary.json` |
| `event_threshold_conn` (100) | cùng căn cứ với `event_threshold_pps` (kiểm theo bước 5s, `phan_C.txt`) |

### measured.attack.syn_flood

SYN flood KHÔNG gây hại ở cả 3 mức. Chặn RST ở attacker đã có tác dụng (gói attacker = số SYN, hàng đợi web đầy khoảng 2000 kết nối dở dang): results/baseline/syn_rst_check_20261225_000715/. Tắt SYN cookies cũng không đổi: benign p95 33,1-33,2ms, mất 2,0% (results/baseline/20261225_004715/, 1 lượt, 500 gói/giây), vì Linux vẫn nhận SYN của máy đã từng kết nối (tcp_metrics); xóa tcp_metrics của web thì probe mới quá 4s (syn_proven_check_20261225_004951/). Đã trả web về mặc định (SYN cookies bật). Số dưới đây đo khi SYN cookies bật.

### chosen.web_cpus

kế thừa compose của minh, KHÔNG có phép đo chọn ra nó. Độ nhạy (cpu_sweep, HTTP flood 100 luồng, attacker 1,0): benign p95 web 0,35 CPU 382-647ms, web 1,0 CPU 54-111ms

### chosen.prober_cpus

mức thấp nhất trong 0.25/0.35/0.5/0.75/1.0 mà probe không bị bó chu kỳ nào, 2 vòng (results/baseline/prober_cpu_20261225_000132/output.txt)

### chosen.default_attack

CHỐT 2026-12-25 đêm (#37, nhóm đã xác nhận; sau khi bàn qua brute_force rồi quay lại http_flood). SPEC §11 ghi SYN flood làm mặc định cho nhóm 2-5, CHƯA sửa SPEC. SYN flood đã đo vô hại trên stack này (SYN cookies + tcp_metrics, mục gate: 0/6 ở CẢ 3 mức, kể cả 1.000.000 pps) nên không dùng được làm mặc định: theo đúng luật gate SPEC §11 ("không đạt thì không báo mitigation (RQ2)"), nhóm 2 (hai attacker, RQ2 là RQ duy nhất của nhóm) sẽ mất trắng giá trị RQ2 nếu giữ SYN flood. Đã thử thêm brute_force (nhắm /login) làm mặc định thay thế, nhưng đo thật cho thấy brute_force và http_flood cùng cơ chế CPU-bound, cùng độ lớn tác động ở 400 luồng (53-54% so với 51-53% benign_lost_pct) — không đáng giữ cả hai. CHỐT: dùng http_flood (đã có đủ dữ liệu sweep 100/200/400 luồng, đã qua gate ở ≥200), bỏ brute_force khỏi vai trò mặc định. brute_force và shrew: đã xóa code, chỉ giữ số đo ở phụ lục dưới làm bằng chứng; chỉ ack_flood và conn_churn còn là kịch bản OOD (SPEC §2), không nối vào ATTACKS/scenario chính thức, không dùng để trả lời RQ.

### chosen.scenario_group_decisions

CHỐT 2026-12-25 đêm (#37). Scenario-runner cho nhóm 2-5 (SPEC §11) CHƯA viết (chỉ có lab/runner.py cho 1 attacker); các quyết định dưới áp dụng khi viết scenario-runner đó.

A. http_flood là attack THẬT cho nhóm 2, 4, 5 (không chỉ đổi nhãn default_attack): SYN flood không đạt gate ở CẢ 3 mức đã đo (kể cả 1.000.000 pps) nên theo đúng luật SPEC §11 ("không đạt thì không báo mitigation (RQ2)"), nhóm 2 (RQ2 là RQ duy nhất) sẽ mất trắng giá trị nếu giữ SYN flood; nhóm 4, 5 (RQ3 trade-off) sẽ bị làm phẳng vì không có thiệt hại thật để so sánh có/không shield. Dùng http_flood (đã đo, đã qua gate) khắc phục cả hai. Mức cường độ cho nhóm 2, 4, 5: RQ của 3 nhóm này là câu hỏi cấu trúc nhị phân (chia nguồn có giảm mitigation, /24 có thay đúng /32, isolate có DENY đúng), KHÔNG so sánh theo cường độ như nhóm 1 — nên dùng MỘT mức duy nhất, không cần sweep nhiều mức (tránh nhân episode, giữ đúng ngân sách ~108 episode của SPEC §11). Chọn mức thấp nhất qua gate rõ ràng (gate: http_flood 100 luồng không rõ ràng 2/6, 200 luồng qua rõ 6/6, 400 luồng cũng qua nhưng cường độ cao hơn mức cần) để không tốn CPU/thời gian không cần thiết. luồng http_flood

B. Nhánh SYN flood của nhóm 1 (vốn so 3 loại SYN/HTTP/port_scan cho RQ2): KHÔNG bỏ, chuyển khung từ RQ2 (mitigation, không báo được vì SYN flood không đạt gate) sang RQ3 (chi phí phản ứng thừa/false-positive) — câu hỏi trở thành "PPO có đề xuất hành động nặng tay (block_subnet) với traffic trông giống tấn công nhưng vô hại không". Dùng lại đúng severity score đã có trong policies.py (MockPPOPolicy, dựa syn_conns/syn_pps thô), không cần đo gì thêm. đổi từ rq2_mitigation

### chosen.syn_flood_rate

CHỐT #67 (Thảo, 2026-12-31): nhánh SYN flood của nhóm 1 (RQ3) chạy `--rate` 2000 gói/s. Đây là cường độ tấn công, không phải ngưỡng gate và không phải mức tối đa. Số đo mục B (A mới, 3 lượt, `measured.attack.syn_flood`): thực tế 1533–1543 kết nối/s, p95 benign 32,8–33,1 ms (benign-only 33,8–35,6 ms), benign mất thêm -6% đến 2%, availability 1,0, đọc telemetry lâu nhất 1,84–1,91 s.

Căn cứ: nhóm này hỏi policy có phản ứng thừa trước traffic giống tấn công nhưng vô hại không (RQ3). 500 và 1000 chưa chạm ngưỡng block của static (0,8, khoảng 909 kết nối mới/s, #56). Trong hai mức chạm ngưỡng, chọn 2000 vì ra lệnh trễ ít hơn: nhiều nhất khoảng 1,8 s, so với 2,7 s ở 1.000.000.

Đo 2026-12-31, `results/baseline/20261231_syn_levels/` (không phòng thủ, 3 lượt mỗi mức, 24 bước, máy cắm sạc):

| `--rate` | Kết nối/s (trung vị) | Bước tấn công có tải ≥ 0,8 | Xử lý một bước lâu nhất (đo) | Ra lệnh trễ nhiều nhất (tính: xử lý − 0,35 s) | p95 benign | Kết luận |
|---|---|---|---|---|---|---|
| 500 | 451 | 0/39 | 1,0 s | 0,7 s | 33,9–34,1 ms | loại: chưa chạm ngưỡng |
| 1000 | 837 | 0/39 (tải 0,789–0,794) | 1,5 s | 1,2 s | 33,5–33,9 ms | loại: chưa chạm ngưỡng |
| 2000 | 1504 | 39/39 | 2,2 s | 1,8 s | 33,5–34,1 ms | chọn |
| 1.000.000 | từ 5000 trở lên (chuẩn hóa bão hòa; mục B đo khoảng 56.000) | 39/39 | 3,1 s | 2,7 s | 33,6–33,8 ms | loại: trễ hơn 2000 |

Không mức nào làm benign mất request hay qua gate. Chu kỳ 5 s giữ được ở cả bốn mức: runner hẹn mốc cố định mỗi 5 s và đọc số liệu trước mốc 0,35 s, nên bước xử lý lâu chỉ ra lệnh trễ. Ở 1.000.000, mỗi lượt có đúng một bước dài 7,3–7,5 s (bước tấn công đầu tiên), các bước sau lại cách nhau 5 s. Tiêu chí C2 ghi trước trong `tieu_chi.txt` (không bước nào quá 5,5 s) đo độ lệch giữa hai bước, không đo việc giữ chu kỳ, nên không dùng làm lý do.

Giới hạn: các mức giữa 1000 và 2000, giữa 2000 và 1.000.000 chưa đo, không khẳng định 2000 là mức tối ưu; đo không có shield; lý do được nêu sau khi đã xem số đo.

`lab/runner.py` đọc khóa này khi `--scenario syn_flood` không truyền `--attack-level` (mức truyền tay vẫn thắng), summary ghi mức đã chạy. Sim train vẫn bốc ngẫu nhiên 500, 2000, 1.000.000.

### chosen.episode_steps

kế thừa SPEC §5. Phần Δt ĐÃ KIỂM (2026-12-25 đêm, #37): chạy thật 1 episode đủ 200 bước qua lab/runner.py (--scenario http_flood --policy no_defense, không shield, sau khi sửa lab/gateway_client.py gọi qua docker exec thay vì HTTP thẳng — xem #38). Kết quả: 200/200 bước, dt trung bình 4,99995s (min 4,89 max 5,11, không trôi dần), tổng đúng 999,99s ≈ 200x5s. Episode hợp lệ (Locust 3961 request, 0 lỗi, verdicts BYPASS=200 đúng vì không dùng shield). results/baseline/20261225_full_episode_200steps/run.log. RESET giữa 2 episode ĐÃ ĐO (2026-12-25 đêm, #38): lab/runner.py KHÔNG có bước reset built-in (chỉ gw.rollback() đầu episode), nên đo bằng reset_lab() của scripts/baseline.py chèn giữa 2 lần `python -m lab.runner` thật (episode ngắn 3 bước, vì reset không phụ thuộc độ dài episode). Reset tổng 5,99s (stop_traffic 0,66; rollback 0,09; conntrack_flush 0,10; web_restart 3,49; web_ready 1,55; counter_reset 0,10), nằm trong dải 5,0-6,1s đã đo ở baseline.py. Episode 2 sau reset có hình dạng y hệt episode 1 (đỉnh 1682 vs 1888 pps, về nền ~17 pps ở bước 3), không dư trạng thái. Mỗi episode 3 bước (15s) tốn 24,48s và 24,41s thực tế => overhead ngoài steps x 5s khoảng 9,4s mỗi episode (khởi động prober/locust, dọn dẹp). n=1 lần reset, 2 episode; overhead 9,4s đo ở episode 3 bước, áp cho 200 bước là GIẢ ĐỊNH (chưa đo thời gian tường của episode 200 bước). Tính lại: 1000 + 9,4 + 6,0 = khoảng 1015s mỗi episode (~16,9 phút) => 108 episode ~30,5 giờ (SPEC ước 30,2 giờ), 60 episode ~16,9 giờ. Đây là phép tính từ số đo, không phải tổng thời gian đo trực tiếp.

### chosen.pps_max

kế thừa SPEC §5; đã kiểm (phan_C.txt): chuẩn hóa log1p thì benign tối đa 0,33 (20,6 pps), HTTP flood mọi bước 0,82 trở lên (1848 pps)

### chosen.conn_max

kế thừa SPEC §5; đã kiểm: benign tối đa 0,12 (1,8 kết nối/s), HTTP flood 0,66 trở lên (266 kết nối/s)

### chosen.event_threshold_pps

kế thừa SPEC §5 (#7); đã kiểm theo bước 5s: benign 0/18 bước vượt, SYN và HTTP flood 18/18 (SYN 500 vượt nhờ ngưỡng kết nối), port scan 6/18 (nmap quét theo đợt). phan_C.txt

### chosen.rate_limit_pps

một giá trị cho sim và lab, sim đang dùng 150 (#8). policies/policies.py đọc giá trị này; enforcer và gateway_client không tự điền, bên gọi phải truyền rate (gateway không đọc config). ĐÃ ĐO (2026-12-25 đêm, #37, scripts/rate_limit_benign_check.py), ĐỦ 3 VÒNG: áp rate_limit thật qua POST /enforce của gateway (enforce.ok=true xác nhận rule đã lên) lên benign1 (10.10.1.11) ở 50/100/150/300/500 pps, trong khi Locust benign vẫn chạy bình thường. results/baseline/20261225_033837_rate_limit_benign, .../20261225_064807_rate_limit_benign, .../20261225_065236_rate_limit_benign (summary.json mỗi thư mục). benign_lost_share qua 3 vòng x 5 mức (50,100,150,300,500pps): vòng 1: 0,2%; 0,6%; 0,2%; -1,1%; 1,9%. vòng 2: 0,2%; -1,5%; -0,6%; 0,6%; 0,6%. vòng 3: -1,1%; -0,6%; 1,5%; 1,5%; 4,9%. Toàn bộ 15 mẫu nằm trong khoảng -1,5% đến 4,9%, không có xu hướng tăng theo rate; latency_p95_ms 4,25-5,36ms, không khác benign-only. KẾT LUẬN (đủ 3 vòng, không còn "1 vòng/mức"): ở mọi mức đã thử, kể cả mức thấp nhất (50pps), rate-limit nhầm lên benign1 KHÔNG gây mất request hay tăng độ trễ đo được, lặp lại ổn định qua 3 lần đo độc lập — biên an toàn còn lớn (benign1 bình thường chỉ ~14-16 pps, mục B). CHƯA đo mức dưới 50pps nên chưa biết ngưỡng thật sự bắt đầu gây hại nằm ở đâu; 150 vẫn giữ nguyên, có căn cứ đo thật đủ 3 vòng thay vì suy đoán.

### chosen.availability_threshold

TẠM, giá trị dự kiến của SPEC §11, không có nguồn ngoài. Mục B: availability 1.0 ở 27/27 lượt nên ngưỡng này không quyết định gate nào.

#62 (Thảo, 2026-12-29): giữ 0,95, ghi "kế thừa, chưa kiểm". (Các lượt đêm 2026-12-29 nêu dưới đây chỉ có `benign1`, tức nửa tải chuẩn.) Đêm 2026-12-29 (`results/overnight_20261229/` (13 episode, 200 bước, HTTP flood 200 luồng; tiêu chí viết trước ở `tieu_chi.txt`, SHA-256 `d57e47b2…` ghi trước episode đầu; tổng hợp lại bằng `python scripts/summarize_overnight.py`)): `health_ok` = 1 ở 200/200 bước của cả 13 lượt, kể cả 4 lượt No-op dưới HTTP flood 200 luồng (p95 health probe riêng 60 bước tấn công 814,6-878,6 ms, nhưng probe vẫn thành công), và `locust.failures` = 0. Điều kiện availability dưới 0,95 chưa kích hoạt lần nào; giữ làm lưới an toàn nếu web sập ở cường độ cao hơn. Một seed, một đêm; không phải số RQ.

### chosen.benign_requests_per_conn

ĐÃ ĐO (2026-12-25 đêm, #37), thay cho số kế thừa từ diễn đàn: tính request/kết nối-mới thật từ 3 vòng mục B (results/baseline/20261225_000837, 001856, 002915/summary.json), mỗi vòng 2 host (benign1, benign2) = 6 mẫu: requests trong cửa sổ 30s / (new_conn_rate mean * 30s). Ratio đo được: 5.30, 4.11, 3.27, 4.38, 3.11, 3.79 -> trung bình 3.99, làm tròn 4. Khớp với thiết kế traffic/locustfile.py (đóng kết nối với xác suất 1/4 sau mỗi request -> kỳ vọng lý thuyết 1/0,25=4), nên đây là số đo xác nhận thiết kế, không phải số độc lập ngoài lab.

### chosen.latency_gate_threshold

ms, TẠM (#35, Thảo 2026-12-24). p95 benign trong cửa sổ đo. Mượn từ ví dụ Google SRE Workbook (không phải chuẩn); đã thấy số đo trước khi chọn.

#61 (Thảo, 2026-12-29): giữ 400 ms. (Các lượt đêm 2026-12-29 nêu dưới đây chỉ có `benign1`, tức nửa tải chuẩn.) Vì 400 ms được chọn sau khi đã thấy số đo, phép kiểm với tiêu chí viết trước (`tieu_chi.txt` T1, T2) chạy đêm 2026-12-29 trên `results/overnight_20261229/` (13 episode, 200 bước, HTTP flood 200 luồng; tiêu chí viết trước ở `tieu_chi.txt`, SHA-256 `d57e47b2…` ghi trước episode đầu; tổng hợp lại bằng `python scripts/summarize_overnight.py`). (a) T1: p95 Locust cả episode của 6 lượt benign-only (3 đầu, 3 cuối đêm) = 35, 36, 36, 36, 36, 36 ms, lớn nhất 36 ms, không lớn hơn 40 ms; hiệu trung vị cuối trừ đầu 0 ms. (b) T2: p95 Locust cả episode của 3 lượt No-op seed 20000 = 740, 760, 740 ms, trung vị 740 ms, không dưới 400 ms. Biên: 400 ms bằng 11,1 lần nền lớn nhất (36) và 54% mức No-op (740). Giới hạn: chỉ số là p95 **cả episode** (gồm các bước ngoài cửa sổ tấn công), không phải p95 trong cửa sổ như gate định nghĩa; p95 của health probe riêng 60 bước tấn công (nguồn khác) là 835,2-878,6 ms ở No-op và 203,8-370,4 ms ở Static, chỉ phù hợp với giả định "p95 cả episode thấp hơn hoặc bằng p95 cửa sổ", chưa phải kiểm trực tiếp. Một seed (20000), một đêm; không phải số RQ. Nhãn TẠM trong `config/experiment.yaml` chưa đổi (đổi config hỏi nhóm).

### chosen.port_scan_gate

TẠM. `min` = 999 = một lượt quét đủ (cổng 1-1000 trừ cổng 80; cổng đóng trả RST nên nmap không gửi lại, theo tài liệu nmap). 999 suy từ thiết kế, khớp số đo (3996 / 4 lượt). Chọn đúng 1 lượt làm ngưỡng là lựa chọn, chưa có nguồn hay phép đo; chưa đo dao động số lượt nmap khi đổi thời lượng hoặc tải. Không dùng 3996 làm ngưỡng vì đó là số đo được, kiểm bằng chính nó thì vòng tròn.

#25. No-op: attacker gửi đủ 4 đợt quét x 999 cổng = 3996 SYN tới cổng khác 80 (counter ip_21_scan). Đo 3996, 3996, 3996. Web chỉ LISTEN cổng 80 (check_env) nên "số cổng dò được" luôn bằng 1: không dùng. Mitigation = số SYN này còn lọt qua gateway sau drop; counter sau drop CHƯA có

A mới (2026-12-27, `results/baseline/muc_B_Amoi_20261227_011552/`): 47952, 48951, 47952 SYN tới cổng khác 80 mỗi lượt, tức 48, 49, 48 lượt quét × 999; tốc độ 800 đến 1000 SYN/s mỗi bước 5s, cả 18/18 bước vượt ngưỡng event. `min` = 999 vẫn qua; ý "4 lượt × 999" ở trên là số đo của A cũ, không còn đúng với A mới.

### chosen.observation_dim

mặc định, #29 (Thảo chốt, nhóm đã xác nhận). Đã kiểm theo bước 5s (phan_C.txt): HTTP flood 200 luồng gấp benign tối đa ít nhất 94 lần về pkt_rate và 154 lần về new_conn_rate, nên theo điều kiện #29 chưa cần chiều 19

### chosen.rate_limit_pps (bổ sung: đo phía tấn công, 2026-12-25)

TẠM. 150 là giá trị kế thừa, chưa chốt. Phía benign đã đo xuống 50 pps (xem mục `chosen.rate_limit_pps` ở trên). Phía tấn công đo bằng policy thăm dò `RateLimitProbePolicy`, không shield, không phải PPO. Điều kiện: HTTP flood 200 luồng, episode 24 bước, tấn công 70s, 3 lượt mỗi mức, một máy Docker Desktop. Mitigation theo SPEC §12: đếm request từ IP attacker trong web access log, so với No-op cùng seed, tính cả cửa sổ tấn công.

| Rate (pps) | 50 | 100 | 150 | 300 | 500 |
|---|---|---|---|---|---|
| A cũ, mitigation theo request | 0,780 | 0,748 | 0,717 | 0,621 | 0,532 |
| A mới (2026-12-27), như trên | 0,791 | 0,756 | 0,726 | 0,643 | 0,541 |
| B (Kali, 2026-12-26), như trên | 0,780 | 0,739 | 0,709 | 0,602 | 0,488 |

Nguồn: `results/baseline/20261225_194049_rate_probe/` (A cũ), `20261227_020737_rate_probe/` (A mới), `20261226_061218_rate_probe/` (B). Rate càng thấp thì mitigation càng cao ở cả ba. 

**Khoảng hở mitigation** (A cũ, rate 150, TTL 30, 3 lượt, policy thăm dò không shield; `results/baseline/20261225_194049_rate_probe/episode_D_http_flood_200_rate_limit_probe_rl150_r{1,2,3}.csv`). Phần lọt đến từ cấu trúc thời gian của vòng điều khiển, không từ mức rate:

| Đoạn hở | Phần lọt so với tải No-op (3 lượt) | Nguyên nhân |
|---|---|---|
| Sau lệnh đầu (2 bước) | 0,080 / 0,079 / 0,080 | rule chỉ lên sau khi policy thấy tấn công |
| Sau khi rule hết TTL (2 bước) | 0,058 / 0,059 / 0,057 | rule tự hết hạn, policy chỉ đặt lại khi thấy pps cao lần nữa |

Chưa giải thích được: bước sau lệnh vẫn lọt khoảng 650 pps dù rule đã lên (giả thuyết counter bước trước đọc sớm trong lúc thu telemetry, phép tính thử 557 so với đo 651, cần đo thời điểm đọc counter); tải attacker trước drop tụt từ khoảng 1900 xuống 625-790 pps khi có rule (giả thuyết attacker đóng vòng, chưa kiểm).

### chosen.rate_limit_ttl_s

TẠM. 60, bằng `duration_s` của catalog (`config/policy.yaml`); mặc định của `RateLimitProbePolicy` và `StaticRulesPolicy` là `POLICY_TTL_S` trong `policies/policies.py` (trước đó 30). Lý do đổi lên 60: qua shield thì luật luôn chạy 60s theo catalog, nên policy không shield cũng phải 60s để có và không shield chỉ khác ở shield. Số đo 30 và 60 chênh 0,013 (n=3, không phân biệt được với nhiễu), nên chọn theo catalog và SPEC, không phải vì 60 đo tốt hơn. Chưa có quyết định chọn TTL (#3). Đợt TTL, rate 150, 3 lượt mỗi mức: TTL 30 cho mitigation theo request 0,707, TTL 60 cho 0,720. Nguồn: `results/baseline/20261225_211959_ttl_test/`. A mới (2026-12-27), cùng đợt, 9/9 hợp lệ: TTL 30 cho 0,704, TTL 60 cho 0,706 (chênh 0,002; A cũ 0,013, B 0,014). Nguồn: `results/baseline/20261227_025519_ttl_test/`; so sánh ở `results/baseline/so_sanh_Amoi_probe_ttl/so_sanh.txt`. Cửa sổ chỉ 14 bước nên khoảng hở lúc rule hết hạn rơi sát cuối cửa sổ; tấn công kéo dài thì TTL ảnh hưởng nhiều hơn (chưa đo).

### chosen.attack_duration_s

CHỐT #57 (Thảo, 2026-12-28): 300s, bắt đầu bước 21 (`--attack-start-step 21 --attack-duration 300`). Trước đó TẠM 70s: `ATTACK_DURATION_S` của `scripts/threshold_sweep.py`, episode 24 bước, đợt quét tự đặt; SPEC §5 ghi episode 200 bước (1000s) nhưng không ghi đoạn tấn công. Căn cứ: 300s = 5 chu kỳ TTL 60s, đủ thấy rule hết hạn rồi bị chặn lại 5 lần. Episode 200 bước, http_flood mức 200, seed 1, cắm sạc, một lần chạy mỗi cấu hình (pilot, không phải số RQ), nguồn `results/duration_check/`: không phòng thủ, web chịu được và hồi phục (health_ok 1,00, độ trễ health p50 654–688 ms trong tấn công, 12 ms sau tấn công); static không shield và static có shield cùng chặn lại ở bước 21, 34, 47, 60, 73, mitigation theo pps nft so với không phòng thủ 0,919 và 0,920. Chưa khớp bộ kịch bản của TV4 (`test_private/`, không đọc); nếu TV4 dùng độ dài khác thì đổi ở đây và ở `config/experiment.yaml`.

### chosen.mitigation_threshold

TẠM. 0,80 là `REDUCTION_MIN` trong `scripts/threshold_analysis.py`, đặt trước khi đo, không có nguồn. Với số đo ở `chosen.rate_limit_pps` (bổ sung) thì chưa mức rate nào đạt (cao nhất 0,780 ở rate 50). Ở A mới cao nhất là 0,791 ở rate 50, B là 0,780: vẫn chưa mức nào đạt. Không đổi ngưỡng cho vừa kết quả.

---

## Phụ lục

Số đo thăm dò đã gỡ khỏi config (brute_force, shrew, ack_flood, conn_churn, cpu_sweep, grid; không phải mức chốt, không phải số RQ, code không đọc): `results/baseline/phu_luc_tham_do.md`, chuyển nguyên văn khối YAML từ `do-nen.md`.
