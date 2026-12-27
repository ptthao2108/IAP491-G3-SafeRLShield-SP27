# Đề xuất cho Minh (lab Docker)

Phát hiện khi đo nền trên nhánh `thảo` ngày 2026-12-24 (laptop Windows, Docker Desktop). Cấu hình lab lấy từ `origin/minh`. Đường dẫn dưới đây là vị trí sau khi merge (`docs/merge-guide.md`). Đây là đề xuất, chưa phải quyết định của nhóm.

Log nằm ở `results/baseline/diag_http_155719/` (gọi tắt là `diag/`).

## 1. Cắm sạc khi đo

- **Hiện trạng:** chạy pin và cắm sạc cho kết quả khác hẳn nhau. Cùng lệnh HTTP flood 25 luồng, 40s: cắm sạc 11563 request (1 lượt); chạy pin 3881 và 3610 (2 lượt).
- **Bằng chứng:** `diag/goc_ac_luong25.log`, `diag/goc_khong_boc_luong25.log`, `diag/lap_cpu025_luong25.log`, `diag/nguon_dien.log`.
- **Đề xuất:** cắm sạc khi đo, ghi trạng thái nguồn điện vào kết quả từng lượt.

## 2. `nmap` thêm `-n`

- **Hiện trạng:** `traffic/attack_runner.py:16` gọi `nmap -sS -T4 -Pn`. Quét port 1-1000 mất 13,22s và 13,24s; thêm `-n` còn 0,26s và 0,21s.
- **Bằng chứng:** `diag/nmap_dns.log`. Phần chênh là do `-n` tắt tra DNS ngược.
- **Đề xuất:** thêm `-n`.
- **Đã thử:** chạy `nmap` trực tiếp trong container. Chưa sửa `attack_runner.py`.

## 3. HTTP flood khởi động chậm

- **Hiện trạng:** `run_http_flood` để mỗi luồng tự dựng urllib opener ở request đầu tiên.
- **Bằng chứng:** A/B 100 luồng, 30s, mỗi bên 2 lượt xen kẽ. Dựng sẵn opener: đủ 100 luồng sau 4,7-4,9s, được 7777-8058 request. Không dựng sẵn: 10,3-11,6s, được 6276-6794 request (`diag/ab_*.log`).
- **Đề xuất:** gọi `urllib.request.install_opener(urllib.request.build_opener())` một lần trước khi tạo luồng.
- **Đã sửa trên `thảo`** (`traffic/attack_runner.py`).

## 4. Số luồng không phải thang cường độ

- **Hiện trạng:** tăng `--concurrency` không làm tăng số request mỗi giây.
- **Bằng chứng** (cắm sạc, attacker 0,25 CPU, web 0,35 CPU):

| Số luồng | Request/giây | Đủ số luồng sau | Log |
|---|---|---|---|
| 25 | 289 (trung bình cả 40s) | không đo | `diag/goc_ac_luong25.log` |
| 100 | 275, 275 (giây 20-40) | 12s | `diag/ac_luong100_*.log` |
| 200 | 251, 229 (giây 20-40) | 30-34s | `diag/ac_luong200_*.log` |
| 500 | 227, 231 (giây 20-40) | chưa đủ sau 40s | `diag/ac_luong500_*.log` |

- **Số luồng quyết định độ trễ, khi attacker không bị bó CPU:** web 0,35, attacker 1,0, 100 luồng thì 98 kết nối cùng mở ở web, web xong khoảng 295 request/giây, `/search` median 304-314ms (gần bằng 98/295 = 0,33s). Ở attacker 0,25 (bị bó ở mọi chu kỳ 100ms) chỉ có 42-48 kết nối mở và median 34-46ms (`results/baseline/queue_check_20261224_170034/summary.txt`).
- **Đề xuất:** khai báo cả số luồng, request/giây đạt được và số chu kỳ attacker bị bó. Muốn tăng request/giây thì đổi CPU của web và attacker, hoặc dùng công cụ phát theo rate.

## 5. Telemetry trả 0 khi đọc quá hạn

- **Hiện trạng:** `gateway/telemetry.py:171` gọi `conntrack -L` với timeout 2s. Quá hạn thì `rc = -1` và các số connection giữ giá trị 0, không có cờ báo lỗi.
- **Bằng chứng:** đọc code. Chưa quan sát thấy xảy ra, nhưng lúc SYN flood mạnh nhất thời gian gateway thu telemetry lên tới 2,19s.
- **Đã quan sát với `/metrics` của web:** `gateway/telemetry.py` gọi với timeout 1s; ở HTTP flood 400 luồng thì 30/36 mẫu có `total_requests = 0` (cờ `metrics_ok = 0`), đúng lúc tấn công mạnh nhất (`results/baseline/grid_20261224_171235.txt`). Health check cũng dùng timeout 1s trong khi probe p95 ở 200 luồng là 0,75-1,0s.
- **Đề xuất:** trả cờ lỗi (hoặc giữ giá trị trước) để policy và shield phân biệt "không đọc được" với "bằng 0", và nâng timeout lên 4s theo SPEC §12.
- **Đã sửa trên `thảo`** (`gateway/telemetry.py`):
  - Counter, conntrack hoặc `/metrics` đọc lỗi thì giữ giá trị trước, kèm `nft.ok`, `conntrack.ok`, `web.metrics_ok`. Tốc độ sau lượt lỗi tính trên cả khoảng bị hụt.
  - Timeout đọc 4s. Health probe chạy một mình tối đa 0,5s, sau đó conntrack và `/metrics` mới đọc song song.
  - Vì sao không đọc song song ngay: khi cắm sạc, web rảnh, song song hoàn toàn cho health latency p50 2,7-2,9ms và p90 3,7ms; chạy probe trước cho p50 1,7ms, p90 2,0ms, ngang bản cũ (p50 1,6ms, p90 1,9-2,1ms). Mỗi ô 2 vòng x 40 mẫu (`results/baseline/telemetry_latency_20261224_230939/`: `ab_par_*`, `ab_moi_*`, `ac_cu_*`, `ac_moi_*`).
  - Đã thử trên lab lúc rảnh và bằng test giả lỗi đọc. Chưa thử dưới tải tấn công.

## 6. Rate limit mặc định thấp hơn traffic benign

- **Hiện trạng:** mặc định 5 packet/giây (`gateway/enforcer.py:118`, `policies/policies.py:102`).
- **Bằng chứng:** mỗi máy benign gửi trung bình 12,7 và 11,9 packet/giây, cao nhất 15,2 (`results/baseline/20261224_143541/benign.json`). Chưa thử áp rate limit lên benign.
- **Đề xuất:** chọn giá trị từ số đo (quyết định #8). *Đổi: SPEC §6 dùng một mức chung 150 pps; đã nối, xem §18.*

## 7. `internal: true` chặn traffic đi qua gateway trên Docker Desktop

- **Hiện trạng:** với compose gốc, client không tới được web server qua gateway trên Docker Desktop 29.8.0.
- **Đã sửa trên `thảo`:** file override `docker-compose.desktop.yml`.
- **Chưa thử:** Docker Engine trên host Linux. Bạn thử giúp bằng compose gốc.

## 8. Lặp action: enforcer giữ nguyên

- **Hiện trạng:** áp lại action lên cùng mục tiêu thì `gateway/enforcer.py:153` xóa rule cũ rồi thêm rule mới, thời hạn tính lại từ đầu. Cứ lặp trước khi hết hạn thì rule không bao giờ hết.
- **Bằng chứng:** đọc code, và chạy `gateway/enforcer.py` với nft giả. SPEC §6 (sửa 2026-12-24, thảo chốt): enforcement thực thi đúng lệnh; ngăn lệnh lặp là việc của shield.
- **Đề xuất:** không sửa chỗ này. Riêng `rate_limit` lên mục tiêu đang block thì nên bỏ qua (SPEC §6).

## 9. Đã sửa trên `thảo`

- `lab/runner.py` không còn hardcode `/home/b1b0y/saferl_shield`.
- `traffic/locustfile.py`: request có timeout 4s (trước đó request bị chặn treo và không được ghi, đã kiểm bằng rule drop thử) và ghi log từng request.
- Health probe chạy trong tiến trình gateway, trái SPEC §4 (`docs/review.md` O16, suy từ code). Phép đo nền dùng prober riêng 10.10.1.30. Code telemetry chưa sửa.

## 10. SYN flood không tạo kết nối nửa mở

- **Hiện trạng:** `run_syn_flood` gửi SYN bằng raw socket, kernel attacker không biết socket đó nên trả RST cho SYN-ACK.
- **Bằng chứng:** đo nền SYN flood, số gói của attacker1 bằng 2 lần số gói SYN (`results/baseline/syn_scan_20261224_175006.txt`, `config/experiment.yaml`). Nguyên nhân RST là suy từ counter.
- **Đã sửa trên `thảo`:** `traffic/attack_runner.py` thêm table `inet saferl_synflood` trong network namespace của attacker, drop RST đi ra cổng web trong lúc SYN flood; `Dockerfile.node` cài `nftables` (cần build lại attacker).
- **Đã thử:** cài và gỡ rule trong `saferl_attacker1`. Chưa chạy SYN flood để xem kết nối nửa mở có còn lại không.

## 11. Benign không mở kết nối mới

- **Hiện trạng:** mỗi user Locust giữ một kết nối suốt lượt: nghỉ 0,5-2s, ngắn hơn keep-alive 5s của uvicorn. `new_conn_rate` của benign bằng 0.
- **Bằng chứng:** `config/experiment.yaml` mục `measured.benign`; `uvicorn --help` trong `saferl_web` (0.58.0, mặc định 5s).
- **Đã sửa trên `thảo`** (`traffic/locustfile.py`): đóng kết nối sau mỗi request với xác suất 1/4 (`chosen.benign_requests_per_conn`; nguồn yếu, xem chú thích trong `experiment.yaml`).
- **Đã đo** (3 lượt, cửa sổ 30s, `results/baseline/benign_conn_20261224_232640/`): 0,77-1,1 kết nối mới/s mỗi máy benign, 3,6-5,1 request mỗi kết nối, p95 33-35ms, availability 100%.

## 12. Attack không gửi được gì vẫn báo hoàn tất

- **Hiện trạng:** `attack_runner.py` nuốt lỗi `sendto` (SYN), bỏ qua mã thoát của nmap, và HTTP flood không tới được web vẫn thoát mã 0.
- **Đã sửa trên `thảo`:** ba trường hợp đó thoát mã khác 0 kèm lý do; `scripts/baseline.py` đánh dấu lượt không hợp lệ khi gateway không thấy gói nào từ attacker1.
- **Đã thử:** unit test. Chưa chạy trên lab thật.

## 13. Health probe của runner phải đi từ phía client

- **Hiện trạng:** `lab/runner.py` lấy `health_ok` và `health_latency_ms` từ probe của gateway, không đi qua chain chặn (SPEC §4).
- **Đã sửa trên `thảo`:** runner probe từ `saferl_prober` mỗi bước, bắn đầu bước; thành công là HTTP 200 trong `probe_success_timeout_ms`; prober hỏng thì dừng trước khi sinh traffic.
- **CPU prober:** ở 0,25 CPU, probe của runner đo dư khoảng 75ms (bị bó CPU lúc khởi động Python). Đã đổi `docker-compose.yml` thành 1,0 CPU, mức thấp nhất trong 5 mức không bị bó (`results/baseline/prober_cpu_20261225_000132/`).
- **Đã thử:** unit test; gọi probe thật trên lab. Chưa chạy trọn episode.


## 14. Runner không dọn khi lỗi giữa episode, và vài chỗ log/summary sai (2026-12-25)

- **Hiện trạng** (đọc `origin/minh:controller/lab_runner.py`): vòng lặp bước không có `try/finally` (chỉ phần cleanup cuối có `try`), nên lỗi gateway ở giữa episode để Locust và attack chạy tiếp, luật còn trên gateway. `gw.rollback()` cuối episode không kiểm kết quả. Cột log cố định theo `10.10.1.21` nên chạy attacker2 thì cột toàn 0. `--attack-start-step` ngoài `1..steps` thì attack không bao giờ chạy mà vẫn ra summary.
- **Lưu ý:** `kill` một tiến trình `docker exec` ở host không dừng tiến trình trong container (`scripts/baseline.py` đã biết, `KILL_SRC`).
- **Đã sửa trên `thảo`** (`lab/runner.py`, `lab/reset.py`): lỗi giữa episode thì kill các `docker exec`, diệt traffic từ bên trong container, rollback rồi ném lại lỗi gốc. Rollback cuối lỗi thì `valid: false` và có `final_rollback_ok`. Cột log theo cả attacker1 và attacker2 (IP lấy từ `config/experiment.yaml`). Attack-start-step ngoài khoảng và scenario lạ bị từ chối trước khi động vào lab. Lệnh bị enforcer bỏ qua (`no_op`) không tính là mitigation đầu tiên.
- **Đã thử:** unit test (`tests/test_runner.py`). Đường abort chưa chạy trên lab thật (cần sinh traffic, chưa hỏi).

## 15. Runner chưa reset giữa episode (SPEC §9)

- **Hiện trạng:** `origin/minh` chỉ `gw.rollback()` đầu episode, không xóa conntrack, không restart web, không reset counter.
- **Đã sửa trên `thảo`:** `lab/reset.py` (`reset_lab`): dừng traffic sót, rollback, `conntrack -F`, restart web, chờ web qua prober, `nft reset counters table inet saferl_defense`. Bước nào lỗi thì dừng, không chạy tiếp. Runner gọi sau khi kiểm prober, trước khi sinh traffic.
- **Đã thử:** unit test (`tests/test_reset.py`); chạy thật trên lab: tổng 5,43s (không có `stop_traffic`) và 7,18s (có `stop_traffic` 1,02s), mỗi mốc n=1. Số 5,99s trong `config/experiment.yaml` là đo từ `reset_lab()` của `scripts/baseline.py`, chưa đo lại cho bản này.
- **Đề xuất cho minh:** `scripts/baseline.py` có bản `reset_lab`/`stop_traffic` riêng; nên cho nó import từ `lab/reset.py` để chỉ còn một bản (chưa làm, để tránh sửa ngoài phạm vi).

## 16. `GatewayClient` gửi lại cả `/enforce`

- **Hiện trạng:** `origin/minh:controller/gateway_client.py` `_post` thử hai lần cho mọi lệnh. Nếu curl hết giờ sau khi gateway đã áp luật, lần hai áp lại và gia hạn timeout. Thân trả về không phải JSON thì `json.loads` ném lỗi giải mã.
- **Đã sửa trên `thảo`** (`lab/gateway_client.py`): `/enforce` không gửi lại; `GET` và `/rollback` (idempotent) vẫn gửi lại một lần; thân không phải JSON thì ném `RuntimeError`. Không gửi `rate` mặc định 5 nữa.
- **Đã thử:** unit test (`tests/test_gateway_client.py`).

## 17. Enforcer: nft và registry lệch nhau, ttl<=0, thiếu unblock (SPEC §6)

- **Hiện trạng** (`origin/minh:gateway/enforcer.py`): `enforce` xóa rule cũ trước khi thêm rule mới; thêm lỗi thì rule cũ mất mà `_active_rules` vẫn ghi còn. `rate_limit` lên target đang block thì thay block bằng rate_limit (hạ mức). `ttl<=0` thành rule không hết hạn. Không có `unblock`. `rollback` xóa registry cả khi flush lỗi. Xóa rule lỗi (kể cả lúc hết hạn) vẫn bỏ registry, rule treo mà không ai biết.
- **Không sửa, và là đúng theo SPEC §6 dòng "Chuyển trạng thái rule" và §9.1 ("lệnh lặp đẩy hạn ra"):** lệnh cùng loại lên target đang có rule vẫn thay rule và tính lại timeout. Chặn lệnh lặp là việc của shield (SC3, RC-302), enforcer không tự chặn, nếu không thì chế độ không shield không đo được tác dụng của shield. *Đổi: ghi chú cục bộ của thảo từng ghi ngược lại, nay đã sửa theo SPEC.*
- **Đã sửa trên `thảo`:** thêm rule mới trước, xóa rule cũ sau (add lỗi thì giữ nguyên); `rate_limit` lên target đang block trả `no_op`; `block` lên `rate_limit` nâng cấp; `ttl<=0` bị từ chối; `unblock` /32 chỉ gỡ rule trong registry của enforcer, target không có rule thì `no_op`, không đụng rule không tag; không đọc được chain hoặc xóa lỗi thì trả lỗi và giữ registry; `rollback` lỗi thì giữ registry.
- **Đã làm (2026-12-27):** `isolate_web` (ID 21): drop mọi nguồn tới 10.10.2.10, chỉ nhận đúng IP web, có TTL, `unblock` và `rollback` gỡ được, `rate_limit`/`block_ip` lên IP web bị từ chối (tránh ghi đè rule isolate); adapter (`lab/enforcement_adapter.py`) gửi ID 21 thay vì ném `UnsupportedAction`. Shield vẫn DENY ID 21 (RC-101), nên chỉ chạy được khi không có shield.
- **Chưa làm:** khái niệm "slot" (rule `/24` hiện tách khỏi rule `/32` của cùng slot, nên "một rule mỗi slot" chưa được áp giữa `/24` và `/32`); chưa có registry bền (mất khi gateway restart).
- **Đã thử:** unit test với nft giả (`tests/test_enforcer.py`, 17 test); chạy thật trên gateway: block, lặp block, rate_limit lên block (`no_op`), unblock, unblock lần hai (`no_op`), ttl=0 (từ chối), rollback. Chưa thử lỗi nft thật (chỉ giả lập).

## 18. Rate-limit 150 pps chưa được nối (SPEC §6)

- **Hiện trạng:** `config/experiment.yaml` chốt `rate_limit_pps: 150` nhưng lab dùng rate 5 (client, server, enforcer) và policies dùng 4-5.
- **Đã sửa trên `thảo`:** `policies/policies.py` đọc `chosen.rate_limit_pps`, thiếu hoặc null thì lỗi. Gateway không có config nên enforcer và client không tự điền: `rate_limit` thiếu `rate` thì bị từ chối.
- **Hệ quả:** mức 150 yếu hơn nhiều so với 4-5; HTTP flood khoảng 2000 pps sẽ lọt nhiều hơn khi chạy `static_rules` và `ppo_mock`. Số liệu pilot cũ (rate 4-5) không so được với số mới.
- **Đã thử:** unit test (`tests/test_rate_limit.py`); gateway thật áp `limit rate over 150/second` (`nft list chain`).

## 19. Thiếu counter sau drop (SPEC §9)

- **Hiện trạng:** chỉ có counter trước drop (chain `telemetry`, priority -10), nên không đo được mitigation.
- **Đã sửa trên `thảo`** (`gateway/telemetry.py`): chain `post_drop` (priority 10, sau chain `forward`) với 16 counter `post_ip_<octet>_<tot|syn|http|scan>`, báo trong khóa `post_drop` của telemetry, tách khỏi observation. Runner ghi `*_post_{tot,http,scan}_pps` cho cả hai attacker.
- **Đã thử:** `nft -c` qua; trên lab thật khi chặn benign2, counter trước drop tăng 21 → 27 còn counter sau drop đứng ở 21. Mitigation HTTP flood vẫn cần đếm từ web access log (SPEC §4, §12). *Đổi: web đã ghi IP nguồn (Y10).*

## 20. Chưa sửa, đề xuất cho minh hoặc nhóm quyết

- **Telemetry có cờ `ok` nhưng runner không dùng:** khi `nft`, `conntrack` hay `post_drop` đọc lỗi, collector trả lại giá trị cũ; runner và policy coi như mới, hàng CSV không đánh dấu. Đề xuất: ghi cờ `ok` thành cột và đánh dấu episode không hợp lệ khi nguồn hỏng kéo dài.
- **CSV chưa tách `proposal_id`, `final_id`, `executed_id` (SPEC §8):** runner ghi `final_action` là action đề xuất cho enforcer, không ghi kết quả thật của enforcer (`ok`, `no_op`, lỗi). Gateway trả `action` và `error` nhưng runner bỏ đi.
- **`gateway/server.py`:** *Đã sửa (2026-12-27):* `/enforce` trả 400 có JSON khi `ttl`/`rate`/`burst` không phải số nguyên (chuỗi, float, bool, null), `action`/`target` không phải chuỗi hoặc thân không phải đối tượng JSON; trước đây `int()` ném lỗi ngoài `try`, kết nối đóng không có JSON. API vẫn `0.0.0.0:8000` không xác thực, nay lọc theo nguồn (`GATEWAY_API_ALLOW`, mặc định `127.0.0.0/8,::1/128,10.10.99.10/32,10.10.99.254/32`, nguồn khác 403, kể cả web_server); chưa xác thực.
- **`--shield`:** đã nối (`lab/runner.py --shield`, adapter `lab/enforcement_adapter.py`, mặc định chạy trong container `controller`); đã chạy thử trên lab Docker Desktop, chưa có PPO thật.
