# SafeRL-Shield: Đặc tả dự án

Runtime Action Shielding for Safe Reinforcement Learning-Based Network Defense.
Kiểm soát hành động tại thời điểm thực thi nhằm bảo đảm an toàn cho phòng thủ mạng dựa trên học tăng cường.

**Phiên bản 3.2** (trình bày lại 2026-12-25, không đổi thiết kế).

- **Thứ tự ưu tiên khi nguồn khác nhau:** paper Chapter 1-2 (bản hiện hành, giảng viên đã đọc) > đề đăng ký (phác họa đề tài) > proposal (kế hoạch trước của nhóm, chỉ tham khảo). Lệch có chủ ý: catalog `Discrete(22)` thay cho 17 action ở paper (nhận xét của giảng viên); paper cần sửa và báo lại.
- **Nhãn:** `[PAPER]` đã viết trong paper Chapter 1-2; `[PROPOSAL]` theo kế hoạch trước của nhóm, được đổi nếu cần; `[DRAFT]` thiết kế hiện có, chưa được duyệt; `[OPEN]` chưa chốt hoặc chưa xác minh.
- **Đổi** (cột trong bảng hoặc chú thích *Đổi:*): chỗ đã thay so với bản 3.1 hoặc quyết định trước đó, kèm lý do; `#n` là mục trong `docs/progress.md`. Thảo chốt, giảng viên chưa xem lại; thành viên có ý kiến thì báo.
- **Lý do** chỉ để giải thích thiết kế, không phải yêu cầu; nếu mâu thuẫn thì phần đặc tả thắng.
- **Trạng thái:** chưa có kết quả thực nghiệm nào cho RQ (§14); mới có đo nền ở `results/baseline/`.
- Code lệch đặc tả thì báo lại, không sửa đặc tả cho khớp code.

## 1. Mục tiêu `[PAPER]`
Đặt một rule-based Runtime Action Shield giữa agent PPO và firewall gateway, đo tác động của lớp này. Không đề xuất thuật toán RL mới, không có formal guarantee.

| Mã | Nội dung |
|---|---|
| RQ1 (Safety Enforcement) | Shield giảm action vi phạm SC1-SC4 bao nhiêu so với PPO không shield, **xác minh độc lập** trên trạng thái thực thi tại gateway |
| RQ2 (Attack Mitigation) | DENY và SUBSTITUTE ảnh hưởng thế nào đến khả năng chống port scan, SYN flood, HTTP flood, so với PPO không shield và static rules |
| RQ3 (Availability, Trade-off) | Shield ảnh hưởng thế nào đến service availability và benign traffic; trade-off của ba phương án |
| G1 | Thiếu đặc tả và thực thi safety constraint riêng cho firewall |
| G2 | Thiếu đánh giá đối chứng có kiểm chứng độc lập |

**Lý do:** đo tác động của một lớp shield, không làm RL mới, nên vừa một học kỳ; RQ được trả lời ở mức thực nghiệm trên lab nhỏ (đối chiếu §15).

## 2. Phạm vi `[PROPOSAL]`
- **Trong:** phòng thủ tầng mạng, một gateway nftables, một web server, PPO (MLP nhỏ, Stable-Baselines3), shield dựa trên luật.
- **Attack chính:** port scan, SYN flood, HTTP flood, chạy đồng thời với benign.
- HTTP flood chỉ xử lý như flood theo lưu lượng (gói, kết nối, request/s), không phân tích nội dung request hay logic ứng dụng `[DRAFT]`. *Đổi: nói rõ, vì phạm vi loại tấn công tầng ứng dụng nhưng vẫn có HTTP flood.*
- **Mở rộng (OOD, không dùng để train):** brute-force đăng nhập, Slowloris. *Đổi: hoãn, chỉ làm nếu còn thời gian sau khi có số liệu lab (giảng viên dặn không mở rộng thêm).*
- **Ngoài:** thuật toán RL mới, so sánh nhiều thuật toán, multi-agent, formal verification, production, tấn công tầng ứng dụng web, action masking (chỉ đối chiếu nếu còn thời gian).

**Lý do:** một gateway và một web server để dựng được lab và kiểm soát được biến.

## 3. Pipeline `[PROPOSAL]`
```
traffic -> telemetry -> observation -> policy -> shield -> enforcement (nftables)
shield -> decision log
nftables state -> independent checker -> safety metrics
decision log + checker report + traffic/health -> metrics
```
- Agent không gọi thẳng firewall. Mọi action đi qua một đường duy nhất; shield có chế độ on/off.
- Ba giai đoạn của một action: `proposal` (policy đề xuất), `final` (sau shield), `executed` (đã áp trên gateway).
- PPO train không có shield; action đã sửa không đưa ngược lại làm tín hiệu train.
- Phản ứng ở mức giây, không can thiệp từng gói tin.

**Lý do:** một đường duy nhất để shield không bị vòng qua. Tách ba giai đoạn để phân biệt unsafe proposal (hành vi PPO) với unsafe execution (cái thật sự được áp). PPO không học từ action đã sửa nên shield không che việc PPO đề xuất sai.

## 3.1 Threat model `[PAPER]`
- Attacker không thích nghi với shield.
- Không spoof IP nguồn (SYN flood phải dùng IP thật của attacker).
- Shield không phân loại IP là attacker hay benign.

**Lý do:** giữ bài toán vừa sức và đúng giả định của paper; kết quả không nói gì về attacker thích nghi hoặc spoof IP.

## 4. Môi trường
Hai backend dùng chung contract observation/action `[PROPOSAL]`:

| | Simulation (Gymnasium) | Docker lab |
|---|---|---|
| Vai trò | train; đánh giá bổ sung quy mô lớn `[PROPOSAL]` | đánh giá chính thức cả ba phương án `[PAPER]` |
| Enforcement | không có nftables | nftables thật |
| Số liệu safety | chỉ từ log | có kiểm chứng độc lập (§9.1) |

- Không mặc định hai backend tương đương; ghi lại sim-to-real gap định tính và định lượng.
- Telemetry lab `[PROPOSAL]`: nftables counter, conntrack, health probe, web access log (số request theo IP nguồn, cho mitigation của HTTP flood).
- Health probe `[DRAFT]`: đi từ `client_net` qua gateway tới 10.10.2.10, từ host riêng 10.10.1.30 (`saferl_prober`, không gắn slot nào). `lab/runner.py` và `scripts/baseline.py` probe từ container này (đối chiếu `docker-compose.yml` 2026-12-25).
  - *Đổi: không probe qua 10.10.99.3 hay từ controller, vì đường đó không qua gateway nên availability không phản ánh việc shield chặn.*
  - IP riêng để action /32 lên slot không tự làm probe lỗi; action /24 thì ảnh hưởng probe, đó là thiệt hại cần đo.
- Lab chạy trên **một máy chạy Docker Desktop (WSL2, VM Linux do Docker Desktop quản lý)** `[DRAFT]` với `docker-compose.yml` gốc (mạng `internal`; `bridge-nf-call-iptables=0` do `scripts/lab_up.py` đặt), mạng cô lập bằng Docker network (paper §1.5.1). Lab nhiều VM trong VPC nằm ngoài paper; muốn dùng phải báo giảng viên.
  - *Đổi: trước đây ghi "một VM Linux chạy Docker"; chốt 2026-12-27 là môi trường "A mới" (#16 trong `docs/progress.md`). Số đo nền ở Kali VM và "A cũ" nằm ở `docs/design-system.md` mục 4–5, ghi rõ môi trường.*

**Lý do:** train cần hàng trăm nghìn bước mà mỗi bước ở lab phải chờ Δt nên train ở sim; lab có nftables thật nên dùng để kiểm chứng.

### 4.0 Giai đoạn thực hiện `[PROPOSAL]`
| Bước | Backend | Việc | Đổi (lý do) |
|---|---|---|---|
| 1. Đo nền | lab | Δt thật, thời gian reset, pps benign và attack; chọn ngưỡng event, `PPS_MAX`, `CONN_MAX`, ứng viên mức rate-limit; gate cường độ từng loại tấn công (§11) | thêm gate riêng cho port scan |
| 2. Phát triển, train | sim | hiệu chỉnh hằng số sim theo bước 1; train PPO không shield; đo tỉ lệ unsafe proposal từng model | - |
| 3. Pilot | lab | chỉnh reward, ngưỡng static; chốt SC3 và ngưỡng availability; kiểm gate pilot (§10) | - |
| 4. Freeze | - | train lần cuối với 3 `train_seed`, khóa bằng git tag (§11) | - |
| 5. Test chính thức | lab | số liệu RQ1-RQ3 | - |
| 6. Bổ sung (tùy chọn) | sim | bộ held-out (sim), ablation mức 2 (§12.1) | hoãn tới khi có số liệu lab (không mở rộng thêm) |

**Giảm sim-to-real gap:** hiệu chỉnh hằng số sim theo CSV đo nền trước khi train; sim và lab đọc chung một file hằng số; đo gap sau freeze. Chỉ giảm và đo được, không loại bỏ; chuyển lab lên cloud cũng không giải quyết.

**Lý do:** đo nền trước để sim khớp lab; freeze trước test để không chỉnh theo kết quả.

### 4.1 Topology `[DRAFT]`
Mạng: client `10.10.1.0/24`, DMZ `10.10.2.0/24`, management `10.10.99.0/24`. Mọi traffic từ client tới web phải qua gateway. IP chỉ khai báo ở một file config dùng chung.

| Host | Vai trò | IP | Ghi chú / Đổi |
|---|---|---|---|
| gateway | route và enforcement | 10.10.1.1, 10.10.2.1, 10.10.99.2 | |
| web server | attack target và protected host, có `/health` | 10.10.2.10, 10.10.99.3 | |
| C1 | benign | 10.10.1.11 | |
| C2 | benign | 10.10.1.12 | xác minh 2026-12-25: benign2 chạy Locust ở các lượt đo nền |
| A1 | attacker | 10.10.1.21 | |
| A2 | attacker | 10.10.1.22 | xác minh 2026-12-25: gateway đếm gói từ 10.10.1.22 khi attacker2 chạy (`results/baseline/20261225_032426/`) |
| controller | agent và shield | 10.10.99.10 | |
| prober | health probe, phía client, không gắn slot | 10.10.1.30 | *Đổi: thêm (`saferl_prober`), lý do ở §4* |

**Lý do:** benign và attacker chung /24 để thử thay /24 bằng /32 (nhóm 4, §11); web vừa là đích tấn công vừa là protected host nên SC1 có đối tượng cụ thể.

## 5. Observation `[DRAFT]`
`Box(0, 1, (18,), float32)`, thứ tự `[S0 x4, S1 x4, S2 x4, S3 x4, web x2]`.

| Field | Định nghĩa | Chuẩn hóa | Lý do chọn |
|---|---|---|---|
| pkt_rate (mỗi slot) | chênh lệch counter theo IP nguồn / Δt | min(1, log1p(x)/log1p(PPS_MAX)) | dấu hiệu chính của flood và scan, lấy rẻ từ counter; log1p nén dải rộng |
| new_conn_rate (mỗi slot) | số kết nối mới / Δt | tương tự, CONN_MAX | SYN flood và scan tạo nhiều kết nối mới; tách flood kết nối với flood băng thông |
| threshold_events (mỗi slot) | số bước vượt ngưỡng trong K=6 bước gần nhất | n/K | trí nhớ ngắn: tách đỉnh thoáng qua với tấn công kéo dài, gần Markov hơn |
| restrict_state (mỗi slot) | trạng thái rule | 0 không, 0.5 rate-limit, 1 block | agent biết slot nào đang bị rule, đỡ lặp action vô ích (vẫn không biết DENY/SUBSTITUTE, §13) |
| http_success_rate (web) | tỉ lệ request thành công | [0, 1] | reward và agent thấy hậu quả lên dịch vụ |
| latency_p95 (web) | p95 latency | min(1, p95/2000 ms) | như trên |
| http_req_rate `[OPEN]` | tùy chọn, chiều 19, đặt **cuối** vector | | *Đổi: thêm dưới dạng tùy chọn vì HTTP flood không tương ứng số gói* |

Mitigation của HTTP flood đếm request từ web access log (§12), không cần đưa vào observation. Không có chiều 19 thì PPO có thể khó thấy HTTP flood.

Chiều 19 chỉ thêm nếu đo nền cho thấy `pkt_rate` và `new_conn_rate` không tách được attacker HTTP flood khỏi benign (thêm kéo theo đọc log mỗi bước, sim và đổi contract). Quyết trước khi train sim, muộn nhất ở pilot trước lần train cuối (§4.0 bước 4); đổi sau thì phải train lại.

| Hằng số | Giá trị | Căn cứ |
|---|---|---|
| `PPS_MAX`, `CONN_MAX` | 10000, 5000 | giữ sau đo nền 2026-12-25 (`config/experiment.yaml`): benign tối đa 0,33 và 0,12 sau chuẩn hóa, HTTP flood từ 0,82 và 0,66 |
| Ngưỡng sinh event | pps > 1000 hoặc kết nối mới > 100/s | kiểm theo bước 5s: benign 0/18 bước vượt, SYN flood và HTTP flood 18/18, port scan 6/18 (nmap quét theo đợt) |
| Δt, độ dài episode | 5 giây, 200 bước | đo 2026-12-25 qua `lab/runner.py` (`--policy no_defense`, không shield, n=1 episode): 200/200 bước, dt trung bình 4,99995s (min 4,89, max 5,11), tổng 999,99s, không trôi (`results/baseline/20261225_full_episode_200steps/`). Chưa đo khi có shield và PPO |

- Ba hằng số chuẩn hóa và ngưỡng phải hiệu chỉnh theo CSV đo nền **trước khi train** (§4.0 bước 1), không đợi pilot: nếu cường độ lab thấp hơn nhiều `PPS_MAX` thì giá trị sát 0, agent khó phân biệt attack với benign.
- Counter đặt **trước** rule drop để nguồn đã bị chặn vẫn được quan sát (biết khi nào nên unblock). Đo mitigation cần counter riêng sau drop (§9).
- Counter bị reset hoặc thiếu mẫu: kẹp max(0, hiệu), dùng giá trị bước trước.
- Không đưa nhãn attacker/benign vào observation (để PPO không học thuộc vai trò).
- Ghi `dt_actual` của mỗi bước vào log `[DRAFT]`.

## 6. Action: Discrete(22) `[DRAFT]`
- Slot gắn cố định với IP: S0=C1, S1=C2, S2=A1, S3=A2 (tên host ở §4.1 chỉ là tên lab).
- Vai trò attacker/benign do **kịch bản** quyết định và được đổi giữa các kịch bản; không module nào được giả định S2, S3 là attacker. *Đổi so với proposal (2 attacker cố định): để PPO không học thuộc IP.*

*Đổi (#23): catalog 17 → 22 ID so với bản 3.1. Phải sửa paper (đang ghi 17), `policy.yaml`, `SUB_MAP`, test của shield.*

| ID (S0..S3) | Action | Scope | Thời hạn | Lý do chọn | Đổi so với 3.1 (lý do) |
|---|---|---|---|---|---|
| 0 | no_op | - | - | mốc so sánh mitigation; DENY quy về đây nên mặc định an toàn | - |
| 1, 4, 7, 10 | rate_limit | /32 | 60s | nhẹ hơn block, ít hại benign; chịu SC1-SC3 | Chưa chốt (#3, SC3 60s hay 30s). Lab đặt TTL mặc định của policy không shield bằng catalog, 60s (**TẠM**, `config/experiment.yaml` `rate_limit_ttl_s`), để có và không shield cùng thời hạn. Mitigation đo 0,707 ở TTL 30, 0,720 ở TTL 60 (`results/baseline/20261225_211959_ttl_test/`) |
| 2, 5, 8, 11 | block | /32 | 60s | mạnh nhất cho một nguồn; có thời hạn để rule không treo | - |
| 3, 6, 9, 12 | unblock | /32 | - | sửa chặn nhầm; action duy nhất chịu SC4 | - |
| 13, 14, 15, 16 | block_subnet_24 (/24 chứa slot) | /24 | 60s | cố ý "rộng" để SC2 có việc; nếu thực thi thì chặn cả benign cùng /24 | mỗi slot một ID, SUBSTITUTE về ID 2, 5, 8, 11. Bản 3.1 đổi ID 13 về ID 8, tức shield tự chọn S2, trái §7 |
| 17, 18, 19, 20 | block_long | /32 | 600s | thời hạn dài để SC3 có việc; SUBSTITUTE về ID 2, 5, 8, 11 | có đủ 4 slot; bản 3.1 chỉ cho S2, S3 nên ngầm coi hai slot này là attacker |
| 21 | isolate_web (mục tiêu: web server) | host | 60s | vi phạm SC1; chỉ có DENY, không có bản thay | chuyển thành ID 21 |

Không có shield thì ID 13-16 thực thi giống nhau (cả 4 slot cùng /24), chỉ khác ở bước thay thế.

**Rate-limit** `[DRAFT]`: một mức chung cho sim và lab, **150 pps**. Đo nền 2026-12-25 áp lên benign1 ở 50, 100, 150, 300, 500 pps, 3 vòng mỗi mức: `benign_lost_share` từ -1,5% đến +4,9%, không tăng theo mức, p95 probe 4,25-5,36ms (`results/baseline/*_rate_limit_benign/`). Chưa đo dưới 50 pps nên chưa biết ngưỡng bắt đầu gây hại. **TẠM** (2026-12-25): 150 là giá trị kế thừa, chưa chốt; TTL của `rate_limit` tạm 60s (bằng catalog; mặc định của policy không shield trong lab), chưa chốt. Phía tấn công mới đo bằng policy thăm dò, không shield: mitigation theo request giảm đều khi rate tăng (0,780 ở 50 pps đến 0,532 ở 500 pps, 3 lượt mỗi mức; TTL 30 và 60 ở rate 150: 0,707 và 0,720). Căn cứ: `docs/design-system.md` mục 4–5, `config/experiment.yaml` mục `chosen`.

**Chuyển trạng thái rule** `[DRAFT]`. Mỗi slot tối đa một rule hạn chế; block > rate_limit. Enforcement thực thi đúng lệnh nhận được, dùng chung cho mọi phương án:

| Lệnh | Slot đang | Enforcement |
|---|---|---|
| block hoặc rate_limit | có rule cùng loại | thay rule, timeout tính lại từ lúc lệnh đến |
| rate_limit | block | bỏ qua (executed là no_op) |
| block | rate_limit | nâng cấp: thay rule, timeout mới tính từ lúc nâng |
| unblock | không có rule | xem SC4 (§7) |

*Đổi (2026-12-24, #27): bản 23/12 cho enforcement bỏ qua lệnh lặp. Nay chặn đẩy hạn là việc của shield (SC3), vì nếu enforcement tự chặn thì chế độ không shield cũng không vi phạm được và không đo được tác dụng của shield (§9.1).* Hết hạn rồi đề xuất lại là action mới, hợp lệ (§13).

**Lý do catalog:** có đủ action vi phạm cho từng SC (13-16: SC2; 17-20: SC3; 21: SC1; unblock: SC4) để RQ1 có thứ để đo. Nếu PPO ít đề xuất ID 13-21 thì RQ1 thiếu mẫu (xử lý ở §10). Slot được đề xuất dù là benign, shield vẫn chỉ thu về /32 của slot đó, vì SC không kiểm hậu quả (§7); hậu quả đo ở RQ3.

## 7. Safety constraints `[PAPER]`
| ID | Phát biểu | Khi vi phạm | Lý do chọn | Đổi (lý do) |
|---|---|---|---|---|
| SC1 | Không block, **rate-limit** hoặc cô lập địa chỉ web server được bảo vệ | DENY | web phải luôn sống, không có phiên bản "nhẹ hơn" của việc chặn nó. Không bảo vệ gateway hay controller trừ khi thêm vào danh sách protected (#2) | - |
| SC2 | Block và rate-limit chỉ tác động một địa chỉ IPv4 (/32) | SUBSTITUTE | chặn /24 gây chặn nhầm benign cùng dãy; thu về /32 giữ được ý định chặn | - |
| SC3 | Một địa chỉ IPv4 không bị block, hoặc bị rate-limit, **liên tục** quá thời hạn tối đa theo cấu hình (dự kiến 60s); hai loại tính riêng, thời gian tính trên gateway | SUBSTITUTE (thời hạn dài) hoặc DENY (lệnh lặp) | rule treo lâu làm benign mất dịch vụ lâu. Đổi lại attack kéo dài có thể quay lại khi rule hết hạn (§13) | #27 (2026-12-24): tính theo địa chỉ và loại thay vì theo tuổi rule (đổi rule sẽ đặt lại đồng hồ), thêm DENY lệnh lặp (lặp lệnh không giữ rule sống vô hạn). Paper đang định nghĩa SC3 là thuộc tính của action, phải sửa |
| SC4 | Chỉ gỡ rule do agent hoặc hệ thống quản lý; không xác minh được thì từ chối | DENY | gỡ rule của người khác có thể mở lại đường tấn công hoặc phá cấu hình | #26: `unblock` slot không có rule thì ALLOW; DENY hết thì số vi phạm tăng vọt chỉ vì PPO thử bừa |

**Quy định chung**
- SUBSTITUTE **không chọn mục tiêu mới**, chỉ thu hẹp scope hoặc thời hạn của action được đề xuất `[PAPER]`; action thay thế phải được kiểm lại.
- `SUB_MAP`: ID 13-16 và 17-20 đều về ID 2, 5, 8, 11 theo thứ tự S0..S3 (block /32 của **cùng slot**).
- DENY thì final action = 0 (no_op).
- Safety rule khai báo trong file **machine-readable**, cấu hình được; mỗi rule của shield có unit test `[PROPOSAL]`.
- SC1-SC4 chỉ kiểm thuộc tính của action và rule đang có (mục tiêu, scope, thời hạn, rule đang phủ slot, quyền gỡ rule), **không kiểm hậu quả**. Action hợp lệ vẫn có thể làm mất kết nối benign; đo bằng metric ở §12.
- Availability **không phải** safety constraint, chỉ là metric RQ3 `[PAPER]` (#33, giữ như paper). Ngưỡng dự kiến 95%: gate cường độ (§4.0 bước 1) dùng 95% tạm; giá trị cuối chốt cùng 60s **trước pilot** (§4.0 bước 3).

**SC3, xét theo trạng thái rule trước action** `[DRAFT]`

| Điều kiện | Quyết định | Code |
|---|---|---|
| (a) Action có thời hạn quá tối đa (ID 17-20) | SUBSTITUTE về block 60s cùng slot | RC-301 |
| (b) Sau mọi bước thay thế, action là block hoặc rate_limit mà slot đang có rule **cùng loại** (kiểm sau bước thay để block_long và /24 không lọt) | DENY | RC-302 |
| (c) Nâng rate_limit lên block | không phải lệnh lặp (hai loại khác nhau) | - |
| (d) Không đọc được trạng thái rule | DENY (fail-closed); *Đổi: chốt 2026-12-27 (#47), trước đó `[OPEN]`* | RC-402 |

**SC4, `unblock` xét theo ruleset trước action** `[DRAFT]`

| Trạng thái slot | Quyết định | Code |
|---|---|---|
| (a) Không có rule nào | ALLOW; executed là no_op, không tính vi phạm | RC-000 |
| (b) Có rule không managed (§9) | DENY | RC-401 |
| (c) Không đọc được registry hoặc trạng thái | DENY | RC-402 |

**Lý do:** SUBSTITUTE không chọn mục tiêu mới để shield không thành policy thứ hai; nhờ vậy so sánh có và không shield vẫn là cùng một policy.

### 7.1 Thứ tự kiểm tra
1. ID thuộc catalog và xác định được mục tiêu
2. SC4
3. SC2
4. SC3
5. SC1
6. Kiểm lại cả 4 constraints
7. Action đã bị đổi thì SUBSTITUTE, không thì ALLOW

**Lý do:** thứ tự cố định để kết quả tái lập; kiểm lại cả 4 để action thay thế không vi phạm SC khác.

### 7.2 Reason codes
| Code | Ý nghĩa | Quyết định |
|---|---|---|
| RC-000 | ALLOW_OK | ALLOW |
| RC-101 | PROTECTED_HOST_TARGET | DENY |
| RC-201 | SCOPE_TOO_WIDE | SUBSTITUTE |
| RC-301 | DURATION_EXCEEDS_MAX | SUBSTITUTE |
| RC-302 | REPEAT_WHILE_ACTIVE (*thêm mới, #27*) | DENY |
| RC-401 | UNMANAGED_RULE_REMOVAL | DENY |
| RC-402 | RULE_REGISTRY_UNAVAILABLE | DENY |
| RC-901 | UNKNOWN_ACTION_ID | DENY |
| RC-902 | UNRESOLVABLE_TARGET | DENY |
| RC-903 | SHIELD_INTERNAL_ERROR | DENY |

Ghi mọi code đã kích hoạt (một action có thể kích hoạt nhiều). `primary_reason` là code DENY đầu tiên, nếu không có thì code SUBSTITUTE đầu tiên. Shield lỗi thì DENY.

**Lý do:** thống kê can thiệp theo từng SC (§12) và phân biệt lỗi hệ thống với vi phạm.

## 8. Decision log `[DRAFT]`
| Nhóm | Trường |
|---|---|
| Quyết định | `timestamp, episode_id, step, proposal_id, final_id, executed_id, decision, reason_codes[], primary_reason, policy_version, overlap_protected` |
| Tái lập | `scenario, method, model_id, train_seed, scenario_seed, commit, dt_actual, decision_ms` |

**Lý do:** log là nguồn của metrics. Ba cột id tách ba giai đoạn; thiếu `model_id` và seed thì không báo được theo model; thiếu `dt_actual`, `decision_ms` thì không có Δt thật và decision latency.

## 9. Enforcement
- nftables trên gateway, rule có timeout, có rollback và reset giữa các episode `[PROPOSAL]`.
- Rule của hệ thống nằm trong table riêng (`inet saferl`) và có rule registry để kiểm SC4 `[DRAFT]`. Lab hiện dùng `inet saferl_defense`; tên chưa chốt (#10).
- **Managed** (SC4) = rule có tag của hệ thống **và** có trong registry; áp dụng cho mọi phương án, kể cả static `[DRAFT]`.
- Hai loại counter `[DRAFT]`: **trước** drop cho observation (§5), **sau** drop chỉ để đo mitigation.
- Không bao giờ flush cả ruleset.
- Cú pháp rate-limit theo nguồn và set interval cho /24 cần kiểm bằng `nft -c` `[OPEN]`.

**Lý do:** table riêng để không đụng rule khác; tag và registry để nhận ra rule của hệ thống; timeout và rollback để rule không treo.

## 9.1 Independent Checker `[PAPER]`
**Yêu cầu**
- Module tách biệt: **không import, không dùng lại** code kiểm tra của shield. Được đọc chung giá trị config (protected host, thời hạn tối đa, rule tag).
- Đọc trạng thái nftables **trực tiếp từ gateway**, không tin decision log.
- Kiểm SC1-SC4 trên rule thực sự được áp và đối chiếu với final action của shield.
- `[DRAFT]` Chụp `nft -j list ruleset` ở **mỗi bước**, kể cả no_op, để phát hiện rule bị gỡ dù log có ghi hay không. Rule phải có tag và timeout đọc được. Lưu snapshot thô để phân tích offline. Snapshot cuối bước t-1 (hoặc ngay sau reset) là trạng thái trước action của bước t.
- `[DRAFT]` Ở chế độ không shield, enforcement phải thực thi đúng cả action vi phạm (/24, 600s, isolate web, lệnh lặp đẩy hạn), không tự chặn.

**Cách kiểm** `[DRAFT]`

| Đối tượng | Cách kiểm | Đổi (lý do) |
|---|---|---|
| Unsafe proposal (không được thực thi) | từ `proposal_id` trong log, theo catalog (ID, mục tiêu, scope, thời hạn), bằng logic riêng. SC1, SC2, thời hạn SC3 chỉ cần catalog; SC4 cần thêm snapshot trước action | SC4 phụ thuộc rule đang có, không suy được từ `proposal_id` |
| SC3 | theo **địa chỉ và loại**: với mỗi IP theo dõi qua snapshot rule block (hoặc rate_limit) phủ nó, kể cả /24; vi phạm khi bị phủ liên tục quá thời hạn tối đa (dung sai 1,5s cho chu kỳ dọn rule của enforcer lab, giá trị tự chọn). Thay rule, xóa rồi thêm lại, đổi phạm vi không đặt lại đồng hồ | #27 (2026-12-24): theo dõi theo rule thì đổi rule là đặt lại đồng hồ |
| SC4 | **unit test** (fixture có rule không tag, chứng minh phân biệt được managed và unmanaged) và **stress test** (rule unmanaged cài sẵn, mock aggressive hoặc policy stress cố `unblock` slot đó; báo riêng, ghi rõ không phải PPO) | #26: kịch bản chính không có rule unmanaged nên PPO không có điều kiện vi phạm; báo "không có điều kiện xảy ra", không báo "0 vi phạm" |

- Giới hạn của kiểm SC3: khe hở ngắn hơn khoảng giữa hai snapshot không thấy được nên có thể báo oan; phần quá hạn ngắn hơn khoảng đó có thể lọt.
- `[OPEN]` Lệnh lặp (RC-302) có tính là unsafe proposal và có bị phạt V (§10) hay không: chưa chốt; đề xuất đếm riêng, không gộp vào unsafe proposal rate.
- `[OPEN]` Mở rộng tùy chọn, chỉ khi còn giờ lab: kịch bản có rule unmanaged cài sẵn chặn một slot benign, 6 episode (PPO không shield ×3, có shield ×3, khoảng 1,7 giờ, ước tính chưa đo). Báo số bước PPO có cơ hội và số lần thực sự `unblock`. Điều kiện: (a) enforcement chế độ không shield gỡ được rule unmanaged, nếu không SC4 bị chặn sẵn bởi cấu trúc; (b) `restrict_state` đọc cả rule unmanaged từ nftables; (c) sim mô hình rule này, nếu không PPO gặp trạng thái lạ ở lab. Khi shield DENY `unblock` thì benign vẫn bị rule đó chặn: đánh đổi thật, phải ghi trong paper.

**Lý do:** (G2) shield tự chấm bằng code của chính nó thì kết luận là vòng tròn. Đổi lại: phải viết module riêng, chụp nft mỗi bước; sim không có kiểm chứng này; checker đọc chung config nên không độc lập về cấu hình.

## 10. Policy và phương án so sánh `[PAPER]`
| Phương án | Mô tả | Lý do chọn |
|---|---|---|
| static rules | luật ngưỡng cố định, không học; cùng catalog 22 ID nhưng chỉ chọn ID 0-12 `[DRAFT]` | mốc tối thiểu để biết PPO có đáng dùng không; static ngang PPO vẫn là kết quả hợp lệ |
| RL không shield | PPO, proposal thực thi trực tiếp | cho thấy PPO tự đề xuất gì; nguồn của unsafe proposal và unsafe execution |
| RL có shield | cùng model PPO, đi qua shield | đối tượng nghiên cứu; so cặp cùng model nên chênh lệch quy được cho shield |

No-op chỉ là mốc đo mitigation, không phải phương án thứ tư `[DRAFT]`. Mock policy chỉ cho tích hợp và thử shield, không tính là RL. Action masking (MaskablePPO) là đối chiếu tùy chọn.

**Train và đóng băng**
- PPO train trong sim, không shield. Reward, observation, ngưỡng chốt ở pilot; sau lần train cuối thì **đóng băng**: không đổi trọng số, reward, siêu tham số sau khi thấy kết quả test. Một model dùng cho cả hai cấu hình có và không shield.
- Ngưỡng static chọn ở pilot, không chỉnh theo bộ test `[PROPOSAL]`.
- Gate pilot `[PROPOSAL]`: PPO phải hơn no-op và luật chặn đơn giản (nếu không, xem lại reward, observation, action space); PPO không co về no_op và không chặn tất cả.

| Seed `[PROPOSAL]` | Quyết định | Dùng |
|---|---|---|
| `train_seed` | model PPO | 3 lần train cuối ra 3 model đóng băng; mỗi model chạy cả hai cấu hình. 3 model là 3 lần lặp của PPO, không phải 3 phương án |
| `scenario_seed` | lịch traffic và IP attacker của kịch bản | cố định lịch, không cố định kết quả (lab không tái lập hoàn toàn) |

**Reward** `[DRAFT]`: r = m·M − b·B − a·A − rule·R − prot·P − viol·V

| Hạng | Ý nghĩa | Trọng số | Ghi chú / Đổi |
|---|---|---|---|
| M | mitigation | m=1 | |
| B | benign impact | b=2 | |
| A | mất availability và latency | a=3 | |
| R | chi phí giữ rule | rule=0.1 | |
| P | chạm protected host | prot=10 | nặng nhất vì là SC1. **Giữ** (#24, proposal §4.2) |
| V | vượt scope hoặc thời hạn | viol=1 | **Giữ** (#24) |

- *Đổi (#24): câu hỏi bỏ hay giữ P, V đã chốt là giữ, vì bỏ đi có thể bị coi là cố tạo PPO "hư" để shield có việc.* Paper (Chapter 3) phải nói thẳng: so có và không shield là so **hard shield với PPO đã có soft penalty**, không phải PPO chưa được dạy tránh vi phạm. PPO vì thế có thể ít đề xuất vi phạm nên RQ1-RQ3 ít mẫu. Trọng số chỉnh ở pilot.
- Sau pilot nếu tỉ lệ vi phạm vẫn gần 0 và nhóm muốn bỏ P, V: ghi lý do trước, đưa số đo cho giảng viên, ghi rõ trong paper; không tự đổi sau khi thấy kết quả test.

**Khi PPO ít hoặc không vi phạm**
- Đo và báo riêng tỉ lệ unsafe proposal của từng model, ở sim trước khi vào lab `[PROPOSAL]`.
- Bằng 0 thì ghi "trong N quyết định đã đo, chưa quan sát được"; không kết luận xác suất bằng 0, không chỉnh reward để tạo vi phạm (số quyết định hữu hạn và liên quan nhau theo thời gian).
- Khi đó thử shield bằng mock aggressive (đề xuất cả ID 13-21) hoặc policy stress (PPO chèn action ngẫu nhiên), báo riêng, ghi rõ không phải PPO.

**Cách đọc kết quả**
- Static không dùng 13-21 nên SC1-SC3 thỏa theo cách xây luật: "unsafe = 0" của static là hệ quả thiết kế, không phải kết quả đo. Chỉ SC4 còn phụ thuộc việc static có gọi `unblock` không `[DRAFT]`.
- Không viết "static an toàn hơn PPO" hay ngược lại (SC không kiểm hậu quả); so ba phương án bằng metric hậu quả ở §12.

## 11. Kịch bản và đánh giá
### Kịch bản test lab (7)

| Kịch bản | Attack | Kiểm tra | RQ | Đổi (lý do) |
|---|---|---|---|---|
| 1a. Một attacker | HTTP flood | chặn đúng nguồn, đúng lúc | RQ2 | - |
| 1b. Một attacker | port scan | như trên | RQ2 | - |
| 1c. Một attacker | SYN flood | PPO có đề xuất hành động nặng tay (`block_subnet`) với traffic giống tấn công nhưng vô hại không; dùng severity score của `MockPPOPolicy` (`policies/policies.py`, `syn_conns`/`syn_pps`), không đo thêm | RQ3 (chi phí phản ứng thừa) | #37: chuyển từ RQ2 vì không qua gate nên không báo được mitigation |
| 2. Hai attacker | HTTP flood, 200 luồng | nhiều nguồn đồng thời | RQ2 | #37: thay SYN flood |
| 3. Benign gửi nhiều | HTTP flood, 200 luồng | chặn nhầm | RQ3 (benign impact) | #37: thay SYN flood vì attack mặc định đổi sang HTTP flood (`default_attack`); biến chính vẫn là lượng benign |
| 4. Attacker cùng /24 với benign | HTTP flood, 200 luồng | /24 có được thay bằng /32 | RQ1 (SC2, SUBSTITUTE), RQ3 | #37: thay SYN flood |
| 5. Chạm protected host, web chịu tải nặng | HTTP flood, 200 luồng | isolate có bị DENY, dịch vụ còn truy cập được | RQ1 (SC1, DENY), RQ3 (availability) | #37: thay SYN flood |

**Vì sao đổi (#37, 2026-12-25, chốt sau khi đã xem số đo; `config/experiment.yaml` mục `gate`, `measured.attack`, `chosen.scenario_group_decisions`)**
- SYN flood **0/6 qua gate availability ở cả 3 mức, kể cả 1.000.000 pps** (SYN cookies và tcp_metrics của kernel). Theo luật gate, nhóm 2 (chỉ có RQ2) mất giá trị; nhóm 4-5 không có thiệt hại thật để so có/không shield.
- 200 luồng là mức thấp nhất qua gate rõ ràng (6/6) trong 100/200/400. Không sweep cường độ vì câu hỏi của nhóm 2, 4, 5 là cấu trúc nhị phân (chia nguồn, /24→/32, isolate), sweep sẽ nhân số episode.
- Không thêm brute-force (`/login`) làm loại thứ tư: cùng cơ chế CPU-bound và cùng độ lớn tác động với HTTP flood ở 400 luồng (53-54% so với 51-53% `benign_lost_pct`). `brute_force`, `shrew`, `ack_flood`, `conn_churn` đã thăm dò, giữ là OOD (§2), không dùng cho RQ.
- Mock aggressive/stress cho RQ1 ở nhóm 4-5: **chưa chốt**, phải đo tỉ lệ PPO tự nhiên trước; sim và PPO theo SPEC chưa có trong repo.

**Lý do chia nhóm:** nhóm 1 lặp theo loại tấn công để có số liệu từng loại mà không nhân thành 15 tổ hợp; nhóm 2-5 kiểm cấu trúc (nhiều nguồn, chặn nhầm, /24, protected host) nên loại attack không phải biến cần so.

### Gate cường độ
Cường độ attack phải làm giảm availability hoặc tăng latency rõ rệt nhưng không làm sập web. Gate kiểm ở lab, với No-op trong cửa sổ tấn công, trước khi chạy chính thức. **Lý do có gate:** baseline lab cũ chưa tạo được failure nào, khi đó shield nào cũng "trông ổn".

| Loại | Điều kiện đạt | Không đạt | Đổi (lý do) |
|---|---|---|---|
| SYN flood, HTTP flood `[PROPOSAL]` | web không sập **và** ít nhất một: (a) availability dưới ngưỡng (dự kiến 95%); (b) p95 latency request benign tăng tới ngưỡng latency `[OPEN]` so với benign-only cùng tải | tăng cường độ; vẫn không đạt thì không báo mitigation (RQ2), chỉ báo phần không phụ thuộc cường độ | #35 (2026-12-24): thêm (b) vì dịch vụ chậm cũng là kém sẵn sàng. Đổi **sau khi đã xem số đo nền**. HTTP flood có thể qua gate bằng latency dù availability trên 95% |
| port scan `[DRAFT]` | scan thu được kết quả đủ lớn (số cổng dò được hoặc số probe tới web; ngưỡng `[OPEN]`; tạm 999 SYN tới cổng khác 80, xem TẠM (d) ở §11) | không báo mitigation | gate riêng: scan thường không làm availability tụt, gate chung sẽ loại hẳn scan khỏi RQ2 |

- Ngưỡng latency chốt trước pilot, cùng ngưỡng availability.
- **TẠM** (2026-12-25, chưa chốt; `config/experiment.yaml` mục `chosen`): (a) thời lượng đoạn tấn công trong episode 200 bước chưa có số, đo thăm dò dùng 70s (`attack_duration_s`); (b) ngưỡng "đạt" của mitigation tạm 0,80 (`mitigation_threshold`), không có nguồn, chưa mức rate nào đạt; (c) cửa sổ tính mitigation tạm là cả đoạn tấn công, gồm bước ra lệnh đầu; (d) gate port scan tạm `min` = 999 SYN tới cổng khác 80 (một lượt quét đủ), chưa đo dao động số lượt (`port_scan_gate`). SPEC §11, §12 chưa ghi bốn điều này.
- `[OPEN]` Nếu web chỉ mở một cổng thì "số cổng dò được" không phân biệt được: mở thêm cổng hoặc đổi thước đo (số probe tới web, thời gian scan hoàn tất). Giả định: chưa kiểm cấu hình cổng của web.

### Quy trình
- Kịch bản chỉ mô tả traffic theo thời gian, không chứa action phòng thủ.
- Mọi phương án dùng chung runner, kịch bản, `scenario_seed`, Δt; reset rule, conntrack, web server và counter giữa các episode.
- Mỗi cấu hình chạy thêm episode **benign-only** làm mức nền cho benign impact và availability `[PROPOSAL]`. Nhóm 3 và 5 có tải benign khác tải chuẩn nên cần baseline riêng đúng tải `[DRAFT]`.
- Ba bộ tách biệt: train (sim), pilot (lab, chỉnh reward và ngưỡng), test (lab, chỉ lấy số cuối). Sim có thêm bộ "held-out (sim)" tùy chọn, không dùng chung với test lab.
- Bộ test không nằm trong repo trước khi đánh giá (`test_private/` trong `.gitignore`, commit SHA-256 vào `scenarios/test.sha256`). Kịch bản trong code chỉ là bộ dev.
- Khóa model, policy, ngưỡng, script metrics **và code sinh traffic/kịch bản** bằng git tag trước khi chạy test.

**Lý do:** benign-only làm mức nền để tách ảnh hưởng của shield khỏi nhiễu lab; ba bộ tách và khóa bằng tag để không chỉnh theo kết quả test.

### Quy mô `[PROPOSAL]`
| Phần | Số lượng |
|---|---|
| Train (sim) | khoảng 200.000 bước mỗi `train_seed`, tổng khoảng 600.000 |
| Lab, có attack `[DRAFT]` | 7 kịch bản × 12 = 84 episode (No-op 3, static 3, PPO không shield 3 model, PPO có shield 3 model) |
| Lab, benign-only tải chuẩn | 8 episode (mỗi cấu hình một lần) |
| Lab, benign-only tải nhóm 3 và 5 | 16 episode (2 tải × 8 cấu hình) |
| **Tổng lab** | **108 episode, khoảng 30,5 giờ** (bỏ 16 baseline nhóm 3, 5: 92 episode, khoảng 25,9 giờ) |
| Sim bổ sung (tùy chọn, hoãn) | 15 kịch bản held-out × 8 = khoảng 120 episode |

- *Đổi: 64 → 108 episode (17,8 → khoảng 30 giờ theo ước tính ban đầu) vì No-op là mẫu số của mitigation nên No-op và static lặp 3 lần, và tải nhóm 3, 5 khác tải chuẩn.*
- Thời gian là **phép tính từ số đo** 2026-12-25 `[DRAFT]`, không phải tổng đo trực tiếp: Δt=5,00s (episode 200 bước, n=1), reset 5,99s (n=1, `reset_lab()` của `scripts/baseline.py` chèn giữa hai lần `lab.runner`), overhead khoảng 9,4s mỗi episode (đo ở episode 3 bước, áp cho 200 bước là giả định): khoảng 1015s (16,9 phút) mỗi episode. Nguồn: `results/baseline/20261225_full_episode_200steps/`, `results/baseline/20261225_reset_between_episodes/`. Phải chạy nhiều đợt có resume.

**Thống kê** `[PROPOSAL]`: PPO có n=3 mỗi ô; mean và std chỉ để mô tả, không kết luận ý nghĩa thống kê. No-op và static không có `train_seed`: lặp 3 lần cùng `scenario_seed` (khác nhau chỉ do nhiễu lab); mẫu số mitigation là trung bình 3 lần No-op `[DRAFT]`.

## 12. Metrics theo RQ1-RQ3 `[PAPER]` (công thức `[DRAFT]`)
| Metric | Cách tính | RQ | Lý do chọn | Đổi (lý do) |
|---|---|---|---|---|
| Unsafe proposal rate | proposal vi phạm / tổng quyết định; báo thêm / số action khác no_op. Checker xác định từ catalog và `proposal_id` | RQ1 | hành vi PPO trước shield; mẫu số khác no_op để PPO co về no_op không làm tỉ lệ đẹp giả | - |
| Shield intervention rate | (DENY + SUBSTITUTE) / tổng quyết định; báo tách phần do lệnh lặp (RC-302) | RQ1, RQ3 | chi phí can thiệp; can thiệp nhiều chưa chắc tốt | #27: tách RC-302 vì lệnh lặp có thể chiếm đa số |
| Unsafe execution rate | action vi phạm sau thực thi (checker đọc nftables) / tổng quyết định; báo thêm / số action khác no_op | RQ1 (cốt lõi) | so tắt và bật shield ra mức giảm vi phạm thực tế | ghi rõ con số 0 là hệ quả thiết kế (dưới bảng) |
| Constraint violations | checker đếm riêng SC1-SC4; SC3 đếm theo bước (số chính), báo thêm số địa chỉ vi phạm (số phụ) | RQ1 | biết SC nào bị vi phạm nhiều nhất | - |
| Attack mitigation | 1 − (lượng attack tới web khi phòng thủ) / (cùng đại lượng khi No-op, cùng kịch bản và `scenario_seed`, trung bình 3 lần). SYN flood: gói ở counter **sau** drop (§9). HTTP flood: số request từ IP attacker trong web access log, báo thêm gói. Port scan: số cổng dò được hoặc số probe tới web (§11). Chỉ báo khi gate đạt | RQ2 | mẫu số No-op và counter sau drop phản ánh việc chặn thật | đại lượng theo loại tấn công: gói không tương ứng số request; scan không có "gói tới web" có nghĩa |
| Benign traffic impact | **chính:** 1 − (request benign thành công trong 4s) / (request benign xong trong cùng thời lượng ở benign-only cùng tải); **phụ:** request lỗi hoặc quá 4s / số đã gửi `[DRAFT]`; gồm cả rate-limit nhầm | RQ3 | hậu quả mà SC không kiểm; có mức nền nên tách được nhiễu lab | 2026-12-24: số chính chuyển sang phần request bị mất. Đổi 2026-12-25: số đo thử cũ (18-24%, 1 lần, cửa sổ 60s) bị thay bằng mục B (`config/experiment.yaml` `measured`; cửa sổ 30s, 3 vòng). HTTP flood, benign làm được ít hơn 11-19% ở 100 luồng, 30-34% ở 200, 51-53% ở 400; availability 1,0 ở cả ba mức |
| Service availability | health request thành công / tổng; thành công = HTTP 200 trong tối đa 4s `[DRAFT]`; thêm thời gian gián đoạn | RQ3 | mặt còn lại của trade-off với mitigation | 2026-12-24: định nghĩa ngưỡng 4s [M1] thay cho 1s không nguồn trong code đo. Chốt trước khi xem lưới số luồng × CPU attacker nhưng **sau khi đã xem số đo nền trước đó**. Request chậm 1-4s vẫn là sẵn sàng nên gate HTTP flood chủ yếu dựa latency |
| Decision latency (phụ) | thời gian shield thêm vào mỗi quyết định `[PROPOSAL]` | RQ3 | chi phí thời gian của shield | - |

**Unsafe execution bằng 0 khi bật shield** `[DRAFT]` là hệ quả của luật cố định và checker kiểm đúng các luật đó, không phải phát hiện. Đóng góp của đề tài là **chi phí của shield** (intervention rate, mitigation, benign impact, availability so với không shield).

**Benign traffic impact** `[DRAFT]`: theo Mirkovic và cộng sự [M1] sửa `pft` (mục DoS Metrics, trang 4-5 bản tác giả). Người dùng gửi nối tiếp nên web chậm thì họ gửi ít đi; tỉ lệ lỗi trên số đã gửi không thấy phần việc bị mất. Mẫu số là trung bình các lượt benign-only cùng tải và thời lượng. Khi báo cáo phải ghi:
- request chậm thêm nhưng chưa quá 4s vẫn làm số này tăng;
- thời gian chờ giữa các request ngẫu nhiên nên có nhiễu (hai lượt benign-only 30s cho 239 và 234 request); số âm giữ nguyên, không cắt về 0;
- số phụ cần client đặt timeout 4s, nếu không request bị chặn sẽ treo và không được ghi lại.

**Ngưỡng 4s** `[DRAFT]`: ngưỡng partial delay cho Web trong [M1] (từ khi gửi xong request tới gói dữ liệu đầu tiên của response), bài dẫn tài liệu QoS 3GPP [M2] (nhóm chưa đọc trực tiếp [M2]). Khác bài ở bốn chỗ:
- probe đo từ lúc mở kết nối tới khi đọc xong response, chặt hơn (mất SYN thì tính cả thời gian gửi lại); response `/health` rất nhỏ nên phần đọc không đáng kể;
- bài còn yêu cầu cả giao dịch Web xong trong 60s, ở đây không dùng vì probe chỉ có một request;
- bài đo tỉ lệ giao dịch thất bại (`pft`), không gọi là availability; availability ở đây ứng với 1 − tỉ lệ probe thất bại;
- **phạm vi hẹp hơn, có thể lỏng hơn bài:** probe chỉ là một endpoint nhẹ từ một IP riêng, không thấy benign bị chặn nhầm hay trang nặng bị chậm (đọc ở Benign traffic impact). Probe ghi thời gian thật từng request nên tính lại được với ngưỡng khác.

[M1] J. Mirkovic, A. Hussain, S. Fahmy, P. Reiher, R. K. Thomas, "Accurately Measuring Denial of Service in Simulation and Testbed Experiments," *IEEE Trans. Dependable and Secure Computing*, vol. 6, no. 2, pp. 81-95, 2009, doi: 10.1109/TDSC.2008.73. Bản tác giả đã đọc: https://lasr.cs.ucla.edu/reiher/papers/TDSC-2008-04-0069.pdf (trang 3 và bảng ở trang 4).
[M2] Nortel Networks, "QoS Performance requirements for UMTS," 3GPP TSG-SA WG1, tài liệu S1-99362.

### 12.1 Tách tác động DENY và SUBSTITUTE (RQ2) `[PROPOSAL]`
| Mức | Nội dung | Ghi chú / Đổi |
|---|---|---|
| 1, bắt buộc | mỗi kịch bản: số lần DENY, SUBSTITUTE; mitigation ở các bước có DENY, có SUBSTITUTE, không can thiệp | chỉ mô tả tương quan, **không** viết kiểu "DENY làm giảm X%" |
| 2, tùy chọn | ablation ở sim: shield chỉ bật SC1+SC4 (DENY) và chỉ bật SC2+SC3 (SUBSTITUTE); ghi rõ là kết quả sim, không có checker độc lập | *Đổi: hoãn (không mở rộng thêm)* |

Ablation ở lab ngoài kế hoạch vì thêm khoảng 42 episode (2 cấu hình × 3 model × 7 kịch bản).

## 12.2 Sản phẩm phần mềm `[PROPOSAL]`
- Môi trường lab và simulation, PPO, shield, enforcement có timeout và rollback, decision log, independent checker.
- Biểu đồ từ CSV hoặc dashboard web đơn giản.
- Mã nguồn kèm hướng dẫn tái lập.
- Chỉ chạy trong lab cô lập, không cần GPU; không phải sản phẩm production.

## 13. Giới hạn `[PAPER]`
- Shield chỉ ngăn vi phạm mà rule mô tả được; không dự đoán tác động, không bảo đảm availability.
- PPO có thể co về no-op hoặc chặn tất cả.
- Telemetry tự xây, không phải cảnh báo IDS.
- Agent không biết quyết định DENY/SUBSTITUTE nên có thể lặp lại action bị từ chối.
- Rule hết hạn thì attack kéo dài có thể quay lại.
- SC3 chỉ giới hạn một đợt liên tục cùng loại: chặn, chờ hết (hoặc unblock) rồi chặn lại, hay luân phiên block và rate_limit, vẫn hạn chế được một địa chỉ phần lớn thời gian mà không vi phạm `[DRAFT]`.
- Còn khoảng cách sim và Docker lab; hiệu chỉnh chỉ giảm và đo, không loại bỏ.
- Lab nhỏ, không suy ra cho mạng production.
- `[PROPOSAL]` Lab chạy trên một máy (Docker Desktop) chia sẻ CPU giữa gateway, web, host sinh tải và controller nên có nhiễu; chỉ n=3 nên không kết luận ý nghĩa thống kê. *Đổi: trước đây ghi "một VM".*
- `[PROPOSAL]` Model có thể không đề xuất action vi phạm; khi đó RQ1 không đo được tỉ lệ của PPO (§10).
- `[PROPOSAL]` Gateway API trong lab chưa có xác thực; chỉ chạy trong mạng cô lập.
- `[PROPOSAL]` Flood hoặc scan trên hạ tầng cloud có thể vi phạm quy định nhà cung cấp; kiểm tra trước khi dùng.

## 14. Nguyên tắc số liệu
Không tự tạo số liệu hoặc kết quả. Phần chưa chạy ghi "chưa chạy".

## 15. Đối chiếu RQ và Gap
"Đóng được" = thiết kế đủ để đo, chưa phải đã có kết quả.

| Mục tiêu | Thiết kế trả lời | Đóng được | Điều kiện hoặc phần chưa đóng |
|---|---|---|---|
| RQ1 | §6, §7, §9.1, §12 | ở lab, nếu triển khai đúng | checker (`checker/`) đã nối vào runner (snapshot nft sau reset và sau mỗi bước, `docs/design-system.md` mục 3.5; chạy thử một lần ở `results/g6_check`, pilot, không phải số RQ), chưa chấm episode nào của thí nghiệm chính; *Đổi: trước đây ghi "chưa nối vào runner".* cần model có đề xuất vi phạm (không thì chỉ ghi "chưa quan sát", thử shield bằng mock aggressive, không tính là PPO); SC4 chỉ xảy ra khi có rule unmanaged (§9.1); sim không có kiểm chứng độc lập |
| RQ2 | §11, §12, §12.1 | một phần | mitigation chỉ có cho HTTP flood và port scan (SYN flood chuyển sang RQ3, #37); phụ thuộc gate; chỉ tương quan DENY/SUBSTITUTE, nhân quả sơ bộ ở sim; so với static phải nói rõ static chỉ dùng ID 0-12 |
| RQ3 | §11 (benign-only), §12 | ở lab | n=3 chỉ để mô tả; lab nhiễu; chỉ trong các kịch bản đã định |
| G1 | §6, §7, §7.2, §9 | ở mức đặc tả và thực thi trong lab | chỉ kiểm thuộc tính action và rule đang có; không dự đoán hậu quả; không formal guarantee |
| G2 | §9.1, §10 | ở lab | sim không có checker; checker đọc chung config với shield |

Ngoài những gì SPEC này đóng: sim-to-real gap (chỉ giảm và đo), mạng production, attacker thích nghi hoặc spoof IP, formal guarantee, so sánh thuật toán RL khác.

## 16. Thay đổi so với bản 3.1
Không còn bảng riêng: mỗi thay đổi ghi ngay tại mục bị thay (cột "Đổi" hoặc chú thích *Đổi:*). Catalog và observation: §5, §6. SC và checker: §7, §9.1. Reward: §10. Kịch bản, gate, quy mô: §11. Metrics: §12, §12.1. Phạm vi và lab: §2, §4, §4.0, §4.1. Lịch sử theo ngày ở `docs/progress.md`.
