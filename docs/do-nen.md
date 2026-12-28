# Đo nền: CPU attacker và mức HTTP flood

Ngày đo 2026-12-24. Người đo: Thảo (TV1). Các lựa chọn dưới đây do Thảo chốt; giảng viên chưa xem lại.

> Môi trường: các số đo và căn cứ ở các mục sau (trừ mục "So sánh môi trường" ngay dưới) là ở "A cũ" (Docker Desktop, `docker-compose.desktop.yml`, mạng không `internal`). Từ 2026-12-27 lab chạy ở "A mới" (`docker-compose.yml` gốc có `internal`, `bridge-nf-call-iptables=0`); khối `measured` và `gate` của `config/experiment.yaml` đã là số A mới.

## So sánh môi trường: A cũ, A mới, B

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

## Quyết định

| Hạng mục | Giá trị | Căn cứ |
|---|---|---|
| CPU web | 0,35 | Giữ giá trị trong compose của Minh, chưa hiệu chỉnh |
| CPU mỗi attacker | 1,0 | Attacker không bị bó CPU (ở 0,5 còn bị bó tới 14% số chu kỳ) |
| HTTP flood | 200 luồng | Benign p95 vượt rõ 400ms ở cả 3 vòng, telemetry vẫn đọc được |
| Availability, benign impact | chậm quá 4s tính là lỗi | Mirkovic và cộng sự (SPEC §12) |
| Gate latency | benign p95 từ 400ms (tạm) | Ví dụ trong Google SRE Workbook, không phải chuẩn; chọn sau khi đã thấy số đo |

## Cách đo

- Laptop i7-1165G7 (4 lõi, 8 luồng), Docker Desktop, cắm sạc.
- Mỗi lượt: reset lab, benign chạy 10s, attack chạy 20s chưa tính, đo 30s. Không áp action phòng thủ.
- Ba vòng xen kẽ với attacker 0,5 CPU. Benign: 2 máy Locust, mỗi máy 5 người dùng.

## Kết quả (web 0,35 CPU, attacker 1,0 CPU)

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

## Vì sao 200 luồng

- 100 luồng: benign p95 382-407ms, sát ngưỡng 400ms.
- 200 luồng: 716-830ms, vượt rõ ở cả ba vòng.
- 400 luồng: telemetry mất phần lớn số request của web.

## Giới hạn

- Số tuyệt đối chỉ đúng với máy này. Đổi máy hoặc đổi CPU thì phải đo lại.
- Probe chỉ gọi `/health` từ một IP riêng, không thấy benign bị chặn nhầm.
- Benign gửi nối tiếp nên web chậm thì gửi ít đi; cột "Bị mất" tính theo cách bù của Mirkovic và gồm cả phần chậm đi.
- Trong lúc đo, người đo có tải và đọc một file PDF trên cùng máy.
- Trong 6 dự đoán ghi trước khi đo, 3 đúng, 2 sai, 1 đúng một phần (`results/baseline/du_doan_20261224_171235.md`).
- SYN flood và port scan đã đo lại với attacker 1,0 CPU ngày 2026-12-25 (`results/baseline/muc_B_20261225_000808/`): cả hai không làm hại web, xem mục `gate` trong `config/experiment.yaml`.

## Dữ liệu

`results/baseline/grid_20261224_171235.txt` liệt kê thư mục của từng lượt (`summary.json`, file thô, log từng request).

## Căn cứ từng giá trị trong `config/experiment.yaml`

Chuyển nguyên văn từ chú thích của file config (2026-12-25 đêm) để config chỉ còn giá trị đã chốt. Mục nào có tên `chosen.<khóa>` là giá trị trong mục `chosen` của config.

Khóa của `chosen` không có mục riêng thì căn cứ nằm ở chỗ sau:

| Khóa | Căn cứ |
|---|---|
| `attacker_cpus` (1,0), `http_flood_concurrency` (200), `probe_success_timeout_ms` và `benign_slow_threshold_ms` (4000) | bảng "Quyết định" ở đầu file; kết quả đo ở mục "Kết quả" |
| `dt_s` (5) | `results/baseline/cpu_sweep_20261224_162939.txt` (mục `cpu_sweep` ở phụ lục); số 5,027s là Δt lớn nhất, nằm ở `results/baseline/20261224_164547/summary.json` |
| `event_threshold_conn` (100) | cùng căn cứ với `event_threshold_pps` (kiểm theo bước 5s, `phan_C.txt`) |

### measured.attack.syn_flood

> SYN flood KHÔNG gây hại ở cả 3 mức. Chặn RST ở attacker đã có tác dụng (gói attacker = số SYN, hàng đợi web đầy
> khoảng 2000 kết nối dở dang): results/baseline/syn_rst_check_20261225_000715/. Tắt SYN cookies cũng không đổi: benign p95
> 33,1-33,2ms, mất 2,0% (results/baseline/20261225_004715/, 1 lượt, 500 gói/giây), vì Linux vẫn nhận SYN của máy đã từng
> kết nối (tcp_metrics); xóa tcp_metrics của web thì probe mới quá 4s (syn_proven_check_20261225_004951/). Đã trả web về
> mặc định (SYN cookies bật). Số dưới đây đo khi SYN cookies bật.

### chosen.web_cpus

> kế thừa compose của minh, KHÔNG có phép đo chọn ra nó. Độ nhạy (cpu_sweep, HTTP flood 100 luồng,
> attacker 1,0): benign p95 web 0,35 CPU 382-647ms, web 1,0 CPU 54-111ms

### chosen.prober_cpus

> mức thấp nhất trong 0.25/0.35/0.5/0.75/1.0 mà probe không bị bó chu kỳ nào,
> 2 vòng (results/baseline/prober_cpu_20261225_000132/output.txt)

### chosen.default_attack

> CHỐT 2026-12-25 đêm (#37, nhóm đã xác nhận; sau khi bàn qua brute_force rồi quay lại http_flood). SPEC §11
> ghi SYN flood làm mặc định cho nhóm 2-5, CHƯA sửa SPEC. SYN flood đã đo vô hại trên stack
> này (SYN cookies + tcp_metrics, mục gate: 0/6 ở CẢ 3 mức, kể cả 1.000.000 pps) nên không
> dùng được làm mặc định: theo đúng luật gate SPEC §11 ("không đạt thì không báo mitigation
> (RQ2)"), nhóm 2 (hai attacker, RQ2 là RQ duy nhất của nhóm) sẽ mất trắng giá trị RQ2 nếu
> giữ SYN flood. Đã thử thêm brute_force (nhắm /login) làm mặc định thay thế, nhưng đo thật
> cho thấy brute_force và http_flood cùng cơ chế CPU-bound, cùng độ lớn tác động ở 400 luồng
> (53-54% so với 51-53% benign_lost_pct) — không đáng giữ cả hai. CHỐT: dùng http_flood (đã
> có đủ dữ liệu sweep 100/200/400 luồng, đã qua gate ở ≥200), bỏ brute_force khỏi vai trò
> mặc định. brute_force và shrew: đã xóa code, chỉ giữ số đo ở phụ lục dưới làm bằng chứng;
> chỉ ack_flood và conn_churn còn là kịch bản OOD (SPEC §2), không nối vào ATTACKS/scenario
> chính thức, không dùng để trả lời RQ.

### chosen.scenario_group_decisions

> CHỐT 2026-12-25 đêm (#37). Scenario-runner cho nhóm 2-5 (SPEC §11) CHƯA viết (chỉ có
> lab/runner.py cho 1 attacker); các quyết định dưới áp dụng khi viết scenario-runner đó.
> A. http_flood là attack THẬT cho nhóm 2, 4, 5 (không chỉ đổi nhãn default_attack): SYN flood không đạt gate ở
> CẢ 3 mức đã đo (kể cả 1.000.000 pps) nên theo đúng luật SPEC §11 ("không đạt thì không báo mitigation (RQ2)"),
> nhóm 2 (RQ2 là RQ duy nhất) sẽ mất trắng giá trị nếu giữ SYN flood; nhóm 4, 5 (RQ3 trade-off) sẽ bị làm phẳng
> vì không có thiệt hại thật để so sánh có/không shield. Dùng http_flood (đã đo, đã qua gate) khắc phục cả hai.
> Mức cường độ cho nhóm 2, 4, 5: RQ của 3 nhóm này là câu hỏi cấu trúc nhị phân (chia nguồn có giảm mitigation,
> /24 có thay đúng /32, isolate có DENY đúng), KHÔNG so sánh theo cường độ như nhóm 1 — nên dùng MỘT mức duy nhất,
> không cần sweep nhiều mức (tránh nhân episode, giữ đúng ngân sách ~108 episode của SPEC §11). Chọn mức thấp
> nhất qua gate rõ ràng (gate: http_flood 100 luồng không rõ ràng 2/6, 200 luồng qua rõ 6/6, 400 luồng cũng qua
> nhưng cường độ cao hơn mức cần) để không tốn CPU/thời gian không cần thiết.
> luồng http_flood
> B. Nhánh SYN flood của nhóm 1 (vốn so 3 loại SYN/HTTP/port_scan cho RQ2): KHÔNG bỏ, chuyển khung từ RQ2 (mitigation,
> không báo được vì SYN flood không đạt gate) sang RQ3 (chi phí phản ứng thừa/false-positive) — câu hỏi trở thành
> "PPO có đề xuất hành động nặng tay (block_subnet) với traffic trông giống tấn công nhưng vô hại không". Dùng lại
> đúng severity score đã có trong policies.py (MockPPOPolicy, dựa syn_conns/syn_pps thô), không cần đo gì thêm.
> đổi từ rq2_mitigation

### chosen.episode_steps

> kế thừa SPEC §5. Phần Δt ĐÃ KIỂM (2026-12-25 đêm, #37): chạy thật 1 episode đủ 200 bước
> qua lab/runner.py (--scenario http_flood --policy no_defense, không shield, sau khi sửa
> lab/gateway_client.py gọi qua docker exec thay vì HTTP thẳng — xem #38). Kết quả: 200/200
> bước, dt trung bình 4,99995s (min 4,89 max 5,11, không trôi dần), tổng đúng 999,99s ≈
> 200x5s. Episode hợp lệ (Locust 3961 request, 0 lỗi, verdicts BYPASS=200 đúng vì không
> dùng shield). results/baseline/20261225_full_episode_200steps/run.log.
> RESET giữa 2 episode ĐÃ ĐO (2026-12-25 đêm, #38): lab/runner.py KHÔNG có bước reset built-in
> (chỉ gw.rollback() đầu episode), nên đo bằng reset_lab() của scripts/baseline.py chèn giữa
> 2 lần `python -m lab.runner` thật (episode ngắn 3 bước, vì reset không phụ thuộc độ dài
> episode). Reset tổng 5,99s (stop_traffic 0,66; rollback 0,09; conntrack_flush 0,10;
> web_restart 3,49; web_ready 1,55; counter_reset 0,10), nằm trong dải 5,0-6,1s đã đo ở
> baseline.py. Episode 2 sau reset có hình dạng y hệt episode 1 (đỉnh 1682 vs 1888 pps, về nền
> ~17 pps ở bước 3), không dư trạng thái. Mỗi episode 3 bước (15s) tốn 24,48s và 24,41s
> thực tế => overhead ngoài steps x 5s khoảng 9,4s mỗi episode (khởi động prober/locust, dọn
> dẹp). n=1 lần reset, 2 episode; overhead 9,4s đo ở episode 3 bước, áp cho 200 bước là GIẢ
> ĐỊNH (chưa đo thời gian tường của episode 200 bước). Tính lại: 1000 + 9,4 + 6,0 = khoảng
> 1015s mỗi episode (~16,9 phút) => 108 episode ~30,5 giờ (SPEC ước 30,2 giờ), 60 episode
> ~16,9 giờ. Đây là phép tính từ số đo, không phải tổng thời gian đo trực tiếp.

### chosen.pps_max

> kế thừa SPEC §5; đã kiểm (phan_C.txt): chuẩn hóa log1p thì benign tối đa 0,33 (20,6 pps),
> HTTP flood mọi bước 0,82 trở lên (1848 pps)

### chosen.conn_max

> kế thừa SPEC §5; đã kiểm: benign tối đa 0,12 (1,8 kết nối/s), HTTP flood 0,66 trở lên (266 kết nối/s)

### chosen.event_threshold_pps

> kế thừa SPEC §5 (#7); đã kiểm theo bước 5s: benign 0/18 bước vượt, SYN và HTTP flood 18/18 (SYN 500
> vượt nhờ ngưỡng kết nối), port scan 6/18 (nmap quét theo đợt). phan_C.txt

### chosen.rate_limit_pps

> một giá trị cho sim và lab, sim đang dùng 150 (#8). policies/policies.py đọc giá trị này; enforcer
> và gateway_client không tự điền, bên gọi phải truyền rate (gateway không đọc config).
> ĐÃ ĐO (2026-12-25 đêm, #37, scripts/rate_limit_benign_check.py), ĐỦ 3 VÒNG: áp rate_limit
> thật qua POST /enforce của gateway (enforce.ok=true xác nhận rule đã lên) lên benign1
> (10.10.1.11) ở 50/100/150/300/500 pps, trong khi Locust benign vẫn chạy bình thường.
> results/baseline/20261225_033837_rate_limit_benign, .../20261225_064807_rate_limit_benign,
> .../20261225_065236_rate_limit_benign (summary.json mỗi thư mục). benign_lost_share qua
> 3 vòng x 5 mức (50,100,150,300,500pps): vòng 1: 0,2%; 0,6%; 0,2%; -1,1%; 1,9%. vòng 2: 0,2%;
> -1,5%; -0,6%; 0,6%; 0,6%. vòng 3: -1,1%; -0,6%; 1,5%; 1,5%; 4,9%. Toàn bộ 15 mẫu nằm trong
> khoảng -1,5% đến 4,9%, không có xu hướng tăng theo rate; latency_p95_ms 4,25-5,36ms, không
> khác benign-only. KẾT LUẬN (đủ 3 vòng, không còn "1 vòng/mức"): ở mọi mức đã thử, kể cả mức
> thấp nhất (50pps), rate-limit nhầm lên benign1 KHÔNG gây mất request hay tăng độ trễ đo
> được, lặp lại ổn định qua 3 lần đo độc lập — biên an toàn còn lớn (benign1 bình thường chỉ
> ~14-16 pps, mục B). CHƯA đo mức dưới 50pps nên chưa biết ngưỡng thật sự bắt đầu gây hại nằm
> ở đâu; 150 vẫn giữ nguyên, có căn cứ đo thật đủ 3 vòng thay vì suy đoán.

### chosen.availability_threshold

> TẠM, giá trị dự kiến của SPEC §11, không có nguồn ngoài. Mục B: availability 1.0 ở 27/27 lượt
> nên ngưỡng này không quyết định gate nào

### chosen.benign_requests_per_conn

> ĐÃ ĐO (2026-12-25 đêm, #37), thay cho số kế thừa từ diễn đàn: tính request/kết nối-mới
> thật từ 3 vòng mục B (results/baseline/20261225_000837, 001856, 002915/summary.json),
> mỗi vòng 2 host (benign1, benign2) = 6 mẫu: requests trong cửa sổ 30s / (new_conn_rate
> mean * 30s). Ratio đo được: 5.30, 4.11, 3.27, 4.38, 3.11, 3.79 -> trung bình 3.99, làm
> tròn 4. Khớp với thiết kế traffic/locustfile.py (đóng kết nối với xác suất 1/4 sau mỗi
> request -> kỳ vọng lý thuyết 1/0,25=4), nên đây là số đo xác nhận thiết kế, không phải
> số độc lập ngoài lab.

### chosen.latency_gate_threshold

> ms, TẠM (#35, Thảo 2026-12-24). p95 benign trong cửa sổ đo. Mượn từ ví dụ
> Google SRE Workbook (không phải chuẩn); đã thấy số đo trước khi chọn

### chosen.port_scan_gate

> TẠM. `min` = 999 = một lượt quét đủ (cổng 1-1000 trừ cổng 80; cổng đóng trả RST nên nmap không gửi lại, theo tài liệu nmap). 999 suy từ thiết kế, khớp số đo (3996 / 4 lượt). Chọn đúng 1 lượt làm ngưỡng là lựa chọn, chưa có nguồn hay phép đo; chưa đo dao động số lượt nmap khi đổi thời lượng hoặc tải. Không dùng 3996 làm ngưỡng vì đó là số đo được, kiểm bằng chính nó thì vòng tròn.
>
> #25. No-op: attacker gửi đủ 4 đợt quét x 999 cổng = 3996 SYN tới
> cổng khác 80 (counter ip_21_scan). Đo 3996, 3996, 3996. Web chỉ LISTEN cổng 80 (check_env) nên
> "số cổng dò được" luôn bằng 1: không dùng. Mitigation = số SYN này còn lọt qua gateway sau drop;
> counter sau drop CHƯA có

> A mới (2026-12-27, `results/baseline/muc_B_Amoi_20261227_011552/`): 47952, 48951, 47952 SYN tới cổng khác 80 mỗi lượt, tức 48, 49, 48 lượt quét × 999; tốc độ 800 đến 1000 SYN/s mỗi bước 5s, cả 18/18 bước vượt ngưỡng event. `min` = 999 vẫn qua; ý "4 lượt × 999" ở trên là số đo của A cũ, không còn đúng với A mới.

### chosen.observation_dim

> mặc định, #29 (Thảo chốt, nhóm đã xác nhận). Đã kiểm theo bước 5s (phan_C.txt): HTTP flood 200
> luồng gấp benign tối đa ít nhất 94 lần về pkt_rate và 154 lần về new_conn_rate, nên theo điều kiện #29
> chưa cần chiều 19

### chosen.rate_limit_pps (bổ sung: đo phía tấn công, 2026-12-25)

> TẠM. 150 là giá trị kế thừa, chưa chốt. Phía benign đã đo xuống 50 pps (xem mục `chosen.rate_limit_pps` ở trên). Phía tấn công đo bằng policy thăm dò `RateLimitProbePolicy`, không shield, không phải PPO.
> Điều kiện: HTTP flood 200 luồng, episode 24 bước, tấn công 70s, 3 lượt mỗi mức, một máy Docker Desktop.
> Mitigation theo SPEC §12: đếm request từ IP attacker trong web access log, so với No-op cùng seed, tính cả cửa sổ tấn công.

| Rate (pps) | 50 | 100 | 150 | 300 | 500 |
|---|---|---|---|---|---|
| A cũ, mitigation theo request | 0,780 | 0,748 | 0,717 | 0,621 | 0,532 |
| A mới (2026-12-27), như trên | 0,791 | 0,756 | 0,726 | 0,643 | 0,541 |
| B (Kali, 2026-12-26), như trên | 0,780 | 0,739 | 0,709 | 0,602 | 0,488 |

> Nguồn: `results/baseline/20261225_194049_rate_probe/` (A cũ), `20261227_020737_rate_probe/` (A mới), `20261226_061218_rate_probe/` (B). Rate càng thấp thì mitigation càng cao ở cả ba. Phân tích khoảng hở: `docs/note-tv3.md`.

### chosen.rate_limit_ttl_s

> TẠM. 60, bằng `duration_s` của catalog (`config/policy.yaml`); mặc định của `RateLimitProbePolicy` và `StaticRulesPolicy` là `POLICY_TTL_S` trong `policies/policies.py` (trước đó 30). Lý do đổi lên 60: qua shield thì luật luôn chạy 60s theo catalog, nên policy không shield cũng phải 60s để có và không shield chỉ khác ở shield. Số đo 30 và 60 chênh 0,013 (n=3, không phân biệt được với nhiễu), nên chọn theo catalog và SPEC, không phải vì 60 đo tốt hơn. Chưa có quyết định chọn TTL (#3).
> Đợt TTL, rate 150, 3 lượt mỗi mức: TTL 30 cho mitigation theo request 0,707, TTL 60 cho 0,720. Nguồn: `results/baseline/20261225_211959_ttl_test/`.
> A mới (2026-12-27), cùng đợt, 9/9 hợp lệ: TTL 30 cho 0,704, TTL 60 cho 0,706 (chênh 0,002; A cũ 0,013, B 0,014). Nguồn: `results/baseline/20261227_025519_ttl_test/`; so sánh ở `results/baseline/so_sanh_Amoi_probe_ttl/so_sanh.txt`.
> Cửa sổ chỉ 14 bước nên khoảng hở lúc rule hết hạn rơi sát cuối cửa sổ; tấn công kéo dài thì TTL ảnh hưởng nhiều hơn (chưa đo).

### chosen.attack_duration_s

> CHỐT #57 (Thảo, 2026-12-28): 300s, bắt đầu bước 21 (`--attack-start-step 21 --attack-duration 300`). Trước đó TẠM 70s: `ATTACK_DURATION_S` của `scripts/threshold_sweep.py`, episode 24 bước, đợt quét tự đặt; SPEC §5 ghi episode 200 bước (1000s) nhưng không ghi đoạn tấn công.
> Căn cứ: 300s = 5 chu kỳ TTL 60s, đủ thấy rule hết hạn rồi bị chặn lại 5 lần. Episode 200 bước, http_flood mức 200, seed 1, cắm sạc, một lần chạy mỗi cấu hình (pilot, không phải số RQ), nguồn `results/duration_check/`: không phòng thủ, web chịu được và hồi phục (health_ok 1,00, độ trễ health p50 654–688 ms trong tấn công, 12 ms sau tấn công); static không shield và static có shield cùng chặn lại ở bước 21, 34, 47, 60, 73, mitigation theo pps nft so với không phòng thủ 0,919 và 0,920. Chưa khớp bộ kịch bản của TV4 (`test_private/`, không đọc); nếu TV4 dùng độ dài khác thì đổi ở đây và ở `config/experiment.yaml`.

### chosen.mitigation_threshold

> TẠM. 0,80 là `REDUCTION_MIN` trong `scripts/threshold_analysis.py`, đặt trước khi đo, không có nguồn. Với số đo ở `chosen.rate_limit_pps` (bổ sung) thì chưa mức rate nào đạt (cao nhất 0,780 ở rate 50). Ở A mới cao nhất là 0,791 ở rate 50, B là 0,780: vẫn chưa mức nào đạt. Không đổi ngưỡng cho vừa kết quả.

## Phụ lục: số đo thăm dò đã gỡ khỏi config

Không phải mức chốt, không phải số RQ, code không đọc. Giữ nguyên văn khối YAML cũ. Code `run_brute_force`, `run_shrew` nhắc trong các khối này đã xóa (#37); chỉ còn số đo.

### measured.attack.brute_force và brute_force_two_attackers (dưới `measured.attack`)

```yaml
    # brute_force (nhiệm vụ 2026-12-25 đêm, #37): POST /login lặp lại (traffic/attack_runner.py run_brute_force), nối vào
    # ATTACKS/attack_args() của scripts/baseline.py cùng đêm đó. 1 attacker (attacker1), 400 luồng, 3 vòng, cắm sạc.
    # results/baseline/20261225_031339/summary.json (brute_force_r1..r3). Chữ ký traffic giống http_flood 400 luồng
    # (cùng endpoint nặng CPU, khác /login thay vì /search): conn_s và pkt_s nằm giữa mức http_flood 200 và 400 luồng,
    # benign_lost_pct cao hơn http_flood 400 luồng (53-54% so với 51-53%). KHÔNG đo gate cường độ riêng cho brute_force.
    brute_force:
      '400': {conn_s: [222.0, 247.5], pkt_s: [1549.7, 1734.6], benign_lost_pct: [53, 54], benign_p95_ms: [1695.7, 1884.0], availability: 1.0, attacker_cpus_used: [0.21, 0.22], telemetry_call_s_max: [2.13, 2.39]}
    # Hai attacker cùng lúc (nhiệm vụ 4d, 2026-12-25 đêm, #37): brute_force đồng thời từ attacker1 VÀ attacker2 (lab/runner.py
    # và scripts/baseline.py đã hỗ trợ --attackers attacker1,attacker2 cùng đêm đó). 3 vòng mỗi mức, cắm sạc.
    # results/baseline/20261225_032426/summary.json (brute_force_c100_r1..r3, brute_force_c200_r1..r3).
    # conn_s/pkt_s là TỔNG của cả 2 IP (mean attacker1 + mean attacker2, gần bằng nhau ở cả 2 mức).
    # So sánh với 1 attacker 400 luồng (measured.attack.brute_force.'400' ở trên, benign_lost_pct 53-54%): 2 attacker x 200
    # luồng (tổng 400 luồng, giống tổng tải) cho benign_lost_pct 52-55% — KHÔNG khác biệt có ý nghĩa so với dồn vào 1 IP,
    # dù mỗi IP khi đó chỉ gửi khoảng một nửa (~120 kết nối mới/s mỗi IP so với ~230/s khi 1 IP gánh hết). Đây là bằng
    # chứng đo được cho điểm mù của shield chặn theo IP nguồn (SC thực thi theo /32 từng IP, SPEC §6/§7): chia tải ra 2 IP
    # không giảm tác động lên benign, chỉ giảm mức mỗi IP riêng lẻ phải gánh — nếu ngưỡng chặn đặt theo từng IP, mỗi IP có
    # thể vẫn ở dưới ngưỡng trong khi tổng tải vẫn đủ gây hại.
    brute_force_two_attackers:
      '100_per_ip': {conn_s_total: [258.4, 265.6], pkt_s_total: [1813.5, 1863.8], benign_lost_pct: [32, 34], benign_p95_ms: [783.7, 873.5], availability: 1.0}
      '200_per_ip': {conn_s_total: [237.2, 242.1], pkt_s_total: [1665.6, 1699.6], benign_lost_pct: [52, 55], benign_p95_ms: [1675.5, 1754.7], availability: 1.0}
```

### oob_shrew_probe, oob_ack_flood_probe, oob_conn_churn_probe (OOD, không phải số RQ)

```yaml
oob_shrew_probe:              # Shrew / low-rate pulsing (nhiệm vụ 4e, 2026-12-25 đêm, #37): mở rộng OOD (SPEC §2), KHÔNG
                              # phải số RQ, KHÔNG nối vào ATTACKS của scripts/baseline.py hay scenario của lab/runner.py.
                              # traffic/attack_runner.py run_shrew() mới thêm cùng đêm đó. 1 vòng thăm dò, 42s, burst
                              # 150ms mỗi 1,0s, 5 luồng, 1 attacker (attacker1). results/baseline/20261225_033609_shrew_probe/run.log.
  burst_ms: 150
  period_s: 1.0
  concurrency: 5
  result: {benign_p95_ms: {benign1: 35.5, benign2: 35.1}, benign_good: 243, availability: 1.0, probe_latency_p95_ms: 6.08,
          probe_slow_ratio_100ms: 0.0, attacker1_pkt_rate_mean: 345.3, attacker1_new_conn_rate_mean: 50.1}
  # So với benign-only mục B (request_30s 232-239, benign_p95_ms 33,7-35,4): benign_good=243 và p95=35,1-35,5ms nằm
  # trong nhiễu của benign-only, KHÔNG thấy tác động. Lý do: duty cycle burst/period = 15%, pkt_rate đỉnh lúc burst
  # ước lượng quanh 345/0,15 ≈ 2300 pps nhưng telemetry lấy mẫu mỗi Δt=5s (gateway/telemetry.py) chỉ thấy trung bình đã
  # pha loãng 345 pps — không phân biệt được với một luồng liên tục cùng mức trung bình, và ở mức 5 luồng này trung bình
  # đó còn quá thấp để gây hại. KẾT LUẬN lượt 1 (5 luồng): KHÔNG thấy tác động ở mức này.
  # LƯỢT THĂM DÒ MẠNH HƠN (2026-12-25, cùng đêm, theo yêu cầu "thử mạnh hơn"): burst=200ms/period=1,0s,
  # concurrency=100, ĐỦ 3 VÒNG (có tác động đo được nên đo tiếp theo đúng điều kiện đã thống nhất).
  # results/baseline/20261225_071132_shrew_probe, .../20261225_071312_shrew_probe, .../20261225_071436_shrew_probe.
  result_strong:
    burst_ms: 200
    period_s: 1.0
    concurrency: 100
    rounds:
      - {benign_p95_ms: [257.8, 270.8], benign_good: 222, probe_latency_p95_ms: 29.39, attacker1_pkt_rate_mean: 1076.9, attacker1_new_conn_rate_mean: 154.8, web_throttled_periods: "131/302"}
      - {benign_p95_ms: [231.6, 257.2], benign_good: 237, probe_latency_p95_ms: 5.17, attacker1_pkt_rate_mean: 911.2, attacker1_new_conn_rate_mean: 130.2, web_throttled_periods: "118/298"}
      - {benign_p95_ms: [274.9, 279.0], benign_good: 222, probe_latency_p95_ms: 169.03, attacker1_pkt_rate_mean: 991.2, attacker1_new_conn_rate_mean: 141.1, web_throttled_periods: "126/300"}
  # KẾT LUẬN (đủ 3 vòng): CÓ tác động thật, lặp lại ổn định — benign_p95_ms tăng từ nền ~33,7-35,4ms (mục B) lên
  # 231,6-279,0ms (~7-8 lần), web bị throttle 118-131/~300 chu kỳ mỗi vòng (so với 0 ở benign-only). Nhưng PHẢI đính
  # chính kỳ vọng ban đầu: ở cường độ đủ để gây hại này, attacker1_pkt_rate_mean (911-1077) và new_conn_rate_mean
  # (130-155) đã nằm quanh hoặc VƯỢT event_threshold_pps=1000 và VƯỢT hẳn event_threshold_conn=100 — tức traffic
  # KHÔNG còn tàng hình với chính các ngưỡng StaticRulesPolicy/MockPPOPolicy đang dùng (giống hệt mẫu hình http_flood
  # vừa phải), không phải điểm mù dựa trên tốc độ trung bình như cơ chế RTO gốc của Kuzmanovic & Knightly. Ngoài ra
  # benign_p95_ms 231,6-279,0ms vẫn nằm DƯỚI latency_gate_threshold=400ms (tạm, #35) — theo đúng công thức gate hiện tại,
  # mức này sẽ KHÔNG được tính là "đủ mạnh" dù benign đã suy giảm trải nghiệm rõ rệt ~7-8 lần so với nền. KẾT LUẬN CUỐI:
  # shrew ở cường độ này gây hại thật và đo lặp lại được, nhưng (a) không chứng minh được điểm mù phát hiện mới so với
  # http_flood đã có, và (b) phơi ra một vùng xám của latency_gate_threshold=400ms (suy giảm rõ nhưng dưới ngưỡng gate)
  # — cần bạn quyết có đáng nối vào ATTACKS chính thức hay giữ là OOD.

oob_ack_flood_probe:           # ACK Flood (nhiệm vụ 4f, 2026-12-25 đêm, agent research đề xuất, #37): mở rộng OOD (SPEC §2),
                              # KHÔNG phải số RQ, KHÔNG nối vào ATTACKS/scenario chính thức. traffic/attack_runner.py
                              # run_ack_flood() mới thêm cùng đêm đó: raw socket, cờ ACK thuần, không bắt tay trước.
                              # 1 vòng thăm dò, 42s, rate~2000pkt/s, 1 attacker. results/baseline/20261225_065750_ack_flood_probe/run.log.
  rate_pps: 2000
  result: {attacker1_pkt_rate_mean: 1512.4, attacker1_syn_rate_mean: 0.0, attacker1_new_conn_rate_mean: 0.0,
          web_conns_from_attacker: 0, web_cpus_used: 0.022, benign_good: 232, availability: 1.0, probe_latency_p95_ms: 2.25}
  # pkt_rate đo được (1512) VƯỢT event_threshold_pps=1000 nhưng syn_rate và new_conn_rate đều bằng 0 — xác nhận đúng giả
  # thuyết: gói ACK thuần không khớp kết nối nào nên không được StaticRulesPolicy/MockPPOPolicy (policies/policies.py)
  # tính là SYN hay kết nối mới, vô hình với cả hai cơ chế phát hiện hiện có. Nhưng web_cpus_used=0,022 và benign_good=232
  # đều nằm trong dải benign-only (mục B) — KHÔNG gây hại gì đo được, vì gateway/kernel drop gói ACK không khớp gần như
  # miễn phí, còn nút thắt cổ chai thật của lab này (CPU xử lý HTTP của web) nằm ở tầng ứng dụng mà ACK flood không chạm
  # tới. KẾT LUẬN: lỗ hổng phát hiện có thật (đo được) nhưng không có giá trị khai thác trên stack này — không đáng đo
  # thêm vòng nào. attacker1 mới dùng ~10% CPU (dư địa nhiều) nhưng gateway cũng gần 0% CPU xử lý, không kỳ vọng tăng
  # rate sẽ đổi kết luận.

oob_conn_churn_probe:          # Connection churn (nhiệm vụ 4f, 2026-12-25 đêm, agent research đề xuất, #37): mở rộng OOD
                              # (SPEC §2), KHÔNG phải số RQ, KHÔNG nối vào ATTACKS/scenario chính thức. run_conn_churn():
                              # mở rồi đóng ngay 1 kết nối TCP đầy đủ, không gửi payload, lặp liên tục nhiều luồng. 1 vòng
                              # thăm dò, 42s, 200 luồng, 1 attacker. results/baseline/20261225_065940_conn_churn_probe/run.log.
  concurrency: 200
  result: {attacker1_pkt_rate_mean: 1594.5, attacker1_syn_rate_mean_approx: 460, attacker1_new_conn_rate_mean: 396.6,
          attacker1_new_conn_rate_p95: 512.5, attacker1_cpus_used: 1.012, attacker1_throttled_periods: 322,
          web_cpus_used: 0.104, benign_good: 241, availability: 1.0, probe_latency_p95_ms: 4.34, errors: 1530}
  # new_conn_rate đo được (397-512/s) CAO HƠN cả brute_force một IP (247-250/s) và vượt xa event_threshold_conn=100 —
  # churn rất ồn trên đúng chỉ số các ngưỡng hiện có đang dùng để phát hiện (syn_conns/http_conns trong policies.py),
  # KHÔNG tàng hình. web_cpus_used chỉ 0,104 (so với brute_force 0,35) vì connect+close rẻ hơn nhiều một request HTTP
  # hoàn chỉnh; benign_good=241 và probe bình thường — KHÔNG gây hại benign đo được. attacker1 đã bão hoà CPU
  # (cpus_used=1,012, throttled 322/322 chu kỳ) kèm 1530 lỗi connect, tức giới hạn thật ở đây là CPU của attacker (1.0),
  # không phải bảng conntrack của gateway — chưa chạm được mức có thể làm cạn conntrack thật. telemetry_call_s của
  # gateway tăng rõ (~1,2s so với ~0,1s baseline, cùng bậc brute_force) cho thấy gateway có bị ảnh hưởng dù benign chưa
  # thấy. KẾT LUẬN: không tàng hình (đã bị các ngưỡng hiện có nhìn thấy nếu áp dụng) và chưa đo được tác động benign —
  # không thêm giá trị mới so với brute_force/http_flood đã có. Muốn kiểm tra đúng giả thuyết cạn conntrack cần nhiều
  # attacker/tiến trình hơn 1 container 1.0 CPU, hoặc đọc trực tiếp kích thước bảng conntrack trên gateway — CHƯA làm.
```

### cpu_sweep

```yaml
cpu_sweep:                    # HTTP flood 100 luồng, 2 lượt mỗi cấu hình, cắm sạc; CHƯA chốt mức CPU
  index: results/baseline/cpu_sweep_20261224_162939.txt
  benign_p95_ms:              # [lượt 1: benign1, benign2] [lượt 2]; khoá là web_cpus/attacker_cpus
    benign_only_0.35: [[34.1, 34.2], [33.5, 33.2]]
    '0.35/0.25': [[108.6, 106.2], [128.9, 92.1]]
    '0.35/1.0': [[382.5, 385.0], [646.7, 609.3]]
    '0.35/2.0': [[431.0, 404.9], [476.5, 462.0]]
    '1.0/1.0': [[56.0, 53.8], [111.4, 105.8]]
    '1.0/2.0': [[173.6, 162.3], [181.7, 178.4]]
  availability: 1.0           # cả 14 lượt
```

### grid

```yaml
grid:                         # web 0,35; HTTP flood; 3 lượt mỗi ô, cắm sạc; CHƯA chốt mức. [nhỏ nhất, lớn nhất] của 3 lượt
  index: results/baseline/grid_20261224_171235.txt
  du_doan: results/baseline/du_doan_20261224_171235.md
  benign_only_request_30s: [238, 233, 235]
  attacker_1.0:               # theo số luồng
    '100': {benign_p95_ms: [389, 407], benign_lost_share: [0.15, 0.19], availability_4s: 1.0, attacker_throttled_pct: [1, 5]}
    '200': {benign_p95_ms: [761, 830], benign_lost_share: [0.31, 0.32], availability_4s: 1.0, attacker_throttled_pct: [0, 2]}
    '400': {benign_p95_ms: [1576, 1692], benign_lost_share: [0.49, 0.50], availability_4s: 1.0, attacker_throttled_pct: [0, 1]}
  attacker_0.5:
    '100': {benign_p95_ms: [382, 513], benign_lost_share: [0.14, 0.20], availability_4s: 1.0, attacker_throttled_pct: [1, 12]}
    '200': {benign_p95_ms: [783, 991], benign_lost_share: [0.27, 0.33], availability_4s: 1.0, attacker_throttled_pct: [0, 14]}
    '400': {benign_p95_ms: [1602, 1728], benign_lost_share: [0.52, 0.53], availability_4s: 1.0, attacker_throttled_pct: [1, 6]}
```
