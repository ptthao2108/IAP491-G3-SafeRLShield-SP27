# SafeRL-Shield: Đặc tả dự án

Runtime Action Shielding for Safe Reinforcement Learning-Based Network Defense.
Kiểm soát hành động tại thời điểm thực thi nhằm bảo đảm an toàn cho phòng thủ mạng dựa trên học tăng cường.

**Phiên bản 3.2** (sửa theo nhận xét của giảng viên, chi tiết thay đổi ở §16 và progress #23-#33; các mục mới là đề xuất, nhóm chưa xác nhận). Thứ tự ưu tiên khi nguồn khác nhau: paper Chapter 1-2 (bản hiện hành, giảng viên đã đọc; lệch có chủ ý: catalog `Discrete(22)` thay cho 17 action ở paper, theo nhận xét của giảng viên, paper cần sửa và báo lại), rồi đề đăng ký (phác họa đề tài), rồi proposal (kế hoạch trước của nhóm, chỉ tham khảo).

**Nhãn:** `[PAPER]` đã viết trong paper Chapter 1-2; `[PROPOSAL]` theo kế hoạch trước của nhóm, được đổi nếu cần; `[DRAFT]` thiết kế hiện có, chưa được duyệt; `[OPEN]` chưa chốt hoặc chưa xác minh.
Code lệch đặc tả thì báo lại, không tự sửa đặc tả cho khớp code.

**Chú giải Lý do / Hệ quả:** các dòng bắt đầu bằng `> **Lý do**` và cột "Lý do → hệ quả" trong bảng do nhóm soạn để giải thích thiết kế. Chúng không phải yêu cầu; nếu mâu thuẫn với nội dung chính thì nội dung chính thắng. "Đóng được" nghĩa là thiết kế đủ để đo, không có nghĩa đã có kết quả: hiện chưa chạy thực nghiệm nào (§14). Bảng tổng hợp ở §15.

## 1. Mục tiêu `[PAPER]`
- Đặt một rule-based Runtime Action Shield giữa agent PPO và firewall gateway, đo tác động của lớp này. Không đề xuất thuật toán RL mới, không có formal guarantee.
- RQ1 (Safety Enforcement): shield giảm action vi phạm SC1-SC4 bao nhiêu so với PPO không shield, **xác minh độc lập** trên trạng thái thực thi tại gateway.
- RQ2 (Attack Mitigation): DENY và SUBSTITUTE ảnh hưởng thế nào đến khả năng chống port scan, SYN flood, HTTP flood, so với PPO không shield và static rules.
- RQ3 (Availability và Trade-off): shield ảnh hưởng thế nào đến service availability và benign traffic; trade-off của ba phương án.
- Gaps: G1 thiếu đặc tả và thực thi safety constraint riêng cho firewall; G2 thiếu đánh giá đối chứng có kiểm chứng độc lập.

> **Lý do:** đề tài đo tác động của một lớp shield chứ không làm RL mới, nên phạm vi vừa một học kỳ. **Hệ quả:** RQ1-RQ3 và G1-G2 được trả lời ở mức thực nghiệm trong một lab nhỏ (đối chiếu ở §15); không có formal guarantee.

## 2. Phạm vi `[PROPOSAL]`
- Trong phạm vi: phòng thủ tầng mạng, một gateway nftables, một web server, PPO (MLP nhỏ, Stable-Baselines3), shield dựa trên luật.
- Attack chính: port scan, SYN flood, HTTP flood, chạy đồng thời với benign. HTTP flood chỉ được xử lý như flood theo lưu lượng (gói, kết nối, request/s); không phân tích nội dung request hay logic ứng dụng `[DRAFT]`.
- Mở rộng (OOD, không dùng để train): brute-force đăng nhập, Slowloris. Hoãn, chỉ làm nếu còn thời gian sau khi có số liệu lab.
- Ngoài phạm vi: thuật toán RL mới, so sánh nhiều thuật toán, multi-agent, formal verification, production, tấn công tầng ứng dụng web (ngoài HTTP flood xử lý như flood lưu lượng), action masking (chỉ là đối chiếu nếu còn thời gian).

> **Lý do:** một gateway và một web server để dựng được lab và kiểm soát được biến. **Hệ quả:** kết quả không suy ra cho mạng production hay tấn công tầng ứng dụng; brute-force và Slowloris chỉ là mở rộng, không dùng để trả lời RQ.

## 3. Pipeline `[PROPOSAL]`
`traffic -> telemetry -> observation -> policy -> shield -> enforcement (nftables)`
`shield -> decision log`
`nftables state -> independent checker -> safety metrics`
`decision log + checker report + traffic/health -> metrics`
- Agent không gọi thẳng firewall. Mọi action đi qua cùng một đường; shield có chế độ on/off.
- Phân biệt `proposal` (policy đề xuất), `final action` (sau shield), `executed action` (đã áp trên gateway).
- Shield không đưa action đã sửa ngược lại làm tín hiệu train. PPO train không có shield.
- Phản ứng ở mức giây, không can thiệp từng gói tin.

> **Lý do:** mọi action đi qua một đường duy nhất để shield không bị vòng qua; tách proposal, final, executed để đo từng giai đoạn. **Hệ quả:** tính được unsafe proposal (hành vi của PPO) khác với unsafe execution (cái thật sự được áp), là nền cho RQ1. Vì PPO không học từ action đã sửa nên shield không che việc PPO đề xuất sai.

## 3.1 Threat model `[PAPER]`
- Attacker không thích nghi với shield.
- Nguồn tấn công không spoof địa chỉ IP nguồn (SYN flood phải dùng IP thật của attacker).
- Shield không phân loại IP là attacker hay benign.

> **Lý do:** giữ bài toán vừa sức và đúng giả định của paper. **Hệ quả:** kết quả không nói gì về attacker thích nghi hoặc spoof IP.

## 4. Môi trường
- Hai backend: **Simulation** (Gymnasium, train và đánh giá bổ sung quy mô lớn `[PROPOSAL]`) và **Docker lab** (đánh giá chính thức cả ba phương án `[PAPER]`). Dùng chung contract observation/action `[PROPOSAL]`.
- Simulation không có nftables: số liệu safety ở đó chỉ lấy từ log; kết luận safety có kiểm chứng độc lập lấy từ lab.
- Không mặc định hai backend tương đương; ghi lại sim-to-real gap định tính và định lượng.
- Telemetry lab lấy từ nftables counter, conntrack, health probe và web access log (số request theo IP nguồn, dùng cho metric mitigation của HTTP flood) `[PROPOSAL]`.
- Health probe `[DRAFT]`: xuất phát từ **phía client** (`client_net`), đi qua gateway tới 10.10.2.10. Không probe qua interface management 10.10.99.3 và không probe từ controller, vì đường đó không qua gateway nên availability không phản ánh việc shield chặn gì. Host probe có IP riêng, không gắn slot nào: action /32 lên slot không tự làm probe lỗi, còn action /24 thì ảnh hưởng probe (đó là thiệt hại cần đo). IP của host probe `[OPEN]` chưa gán.
- Lab chạy trên **một VM Linux chạy Docker** `[DRAFT]`, mạng cô lập bằng Docker network, khớp paper §1.5.1. Lab nhiều VM trong VPC nằm ngoài phạm vi paper; muốn dùng phải báo giảng viên.

> **Lý do:** train cần hàng trăm nghìn bước mà mỗi bước ở lab phải chờ Δt, nên sim để train; lab có nftables thật nên dùng để kiểm chứng. **Hệ quả:** kiểm chứng độc lập của RQ1 chỉ có ở lab; sim-to-real gap được giảm và đo, không loại bỏ (§13).

### 4.0 Giai đoạn thực hiện `[PROPOSAL]`
| Bước | Backend | Việc |
|---|---|---|
| 1. Đo nền | lab | đo Δt thật và thời gian reset, pps của benign và attack; từ đó chọn ngưỡng event, `PPS_MAX`, `CONN_MAX` và ứng viên mức rate-limit; chạy gate cường độ cho từng loại tấn công, gồm gate riêng cho port scan (§11) |
| 2. Phát triển và train | sim | hiệu chỉnh hằng số sim theo bước 1; train PPO không shield; đo tỉ lệ unsafe proposal của từng model |
| 3. Pilot | lab | chỉnh reward, ngưỡng static; chốt SC3 và ngưỡng availability; kiểm gate pilot (§10) |
| 4. Freeze | - | train lần cuối với 3 `train_seed`, khóa bằng git tag (§11) |
| 5. Test chính thức | lab | số liệu cho RQ1-RQ3 |
| 6. Bổ sung (tùy chọn, hoãn: chỉ làm khi đã có số liệu lab) | sim | bộ held-out (sim), ablation mức 2 (§12.1) |

- Giảm sim-to-real gap `[PROPOSAL]`: hiệu chỉnh hằng số sim theo CSV đo nền ở lab trước khi train; sim và lab đọc chung một file hằng số; đo gap sau freeze. Cách này giảm và đo gap, không loại bỏ được: sim vẫn là mô hình đơn giản hóa. Chuyển lab lên cloud không giải quyết gap này.

> **Lý do:** đo nền trước để sim khớp với lab, và freeze trước test để không chỉnh theo kết quả. **Hệ quả:** giảm rủi ro train xong mới phát hiện sim lệch lab; không bảo đảm PPO tốt ở lab.

### 4.1 Topology
| Host | Vai trò | IP | Trạng thái |
|---|---|---|---|
| gateway | route và enforcement | 10.10.1.1, 10.10.2.1, 10.10.99.2 | `[DRAFT]` |
| web server | attack target và protected host, có `/health` | 10.10.2.10, 10.10.99.3 | `[DRAFT]` |
| C1 | benign | 10.10.1.11 | `[DRAFT]` |
| C2 | benign | 10.10.1.12 | `[OPEN]` suy ra, cần xác minh |
| A1 | attacker | 10.10.1.21 | `[DRAFT]` |
| A2 | attacker | 10.10.1.22 | `[OPEN]` suy ra, cần xác minh |
| controller | agent và shield | 10.10.99.10 | `[DRAFT]` |
| prober | health probe, phía client, không gắn slot | chưa gán | `[OPEN]` chưa có trong compose |

- Mạng: client `10.10.1.0/24`, DMZ `10.10.2.0/24`, management `10.10.99.0/24`.
- Mọi traffic từ client tới web server phải đi qua gateway.
- IP chỉ được khai báo ở một file config dùng chung.

> **Lý do:** benign và attacker chung /24 để thử thay /24 bằng /32 (nhóm 4); web vừa là đích tấn công vừa là protected host nên SC1 có đối tượng cụ thể; mọi traffic qua gateway để counter và enforcement thấy hết. **Hệ quả:** nhóm kịch bản 1-5 dựng được; lab chỉ có một gateway và một web nên không mô phỏng mạng lớn.

## 5. Observation `[DRAFT]`
`Box(0, 1, (18,), float32)`, thứ tự `[S0 x4, S1 x4, S2 x4, S3 x4, web x2]`. Tùy chọn `[OPEN]`: thêm `http_req_rate` làm chiều thứ 19, đặt **cuối** vector; chỉ thêm nếu đo nền cho thấy `pkt_rate` và `new_conn_rate` không tách được attacker HTTP flood khỏi benign. Nên quyết trước khi train sim (đổi sau thì phải train lại, vì model đã train không dùng được vector khác kích thước); muộn nhất là ở pilot, trước lần train cuối (§4.0 bước 4).

| Field mỗi slot | Định nghĩa | Chuẩn hóa | Lý do → hệ quả |
|---|---|---|---|
| pkt_rate | chênh lệch counter theo IP nguồn / Δt | min(1, log1p(x)/log1p(PPS_MAX)), PPS_MAX=10000 | Dấu hiệu chính của flood và scan, lấy rẻ từ counter; log1p nén dải rộng. Nếu `PPS_MAX` quá lớn so với cường độ lab thì giá trị sát 0 và agent khó phân biệt attack với benign |
| new_conn_rate | số kết nối mới / Δt | tương tự, CONN_MAX=5000 | SYN flood và scan tạo nhiều kết nối mới. Giúp phân biệt flood kết nối với flood băng thông |
| threshold_events | số bước vượt ngưỡng trong K=6 bước gần nhất | n/K | Observation chỉ là ảnh tức thời nên cần trí nhớ ngắn. Phân biệt đỉnh thoáng qua với tấn công kéo dài; đưa quá trình gần với Markov hơn |
| restrict_state | trạng thái rule | 0 không, 0.5 rate-limit, 1 block | Agent biết slot nào đang bị rule, đỡ lặp action vô ích. Agent vẫn không biết quyết định DENY/SUBSTITUTE (§13) |

- Web: `http_success_rate` trong [0,1]; `latency_p95` = min(1, p95/2000 ms). Mitigation của HTTP flood vẫn đếm request từ web access log (§12), không cần đưa vào observation.
- Ngưỡng sinh event: pps > 1000 hoặc kết nối mới > 100/s `[OPEN]`. Ngưỡng này và `PPS_MAX`, `CONN_MAX` phải hiệu chỉnh theo CSV đo nền ở lab **trước khi train** (§4.0 bước 1), không đợi đến pilot: nếu cường độ lab thấp hơn nhiều so với `PPS_MAX` thì observation chuẩn hóa ra giá trị nhỏ và agent khó phân biệt attack với benign.
- Counter đặt **trước** rule drop, để nguồn đã bị chặn vẫn được quan sát.
- Counter bị reset hoặc thiếu mẫu: kẹp max(0, hiệu), dùng giá trị bước trước.
- Không đưa nhãn attacker/benign vào observation.
- Δt = 5 giây, episode 200 bước `[OPEN]` chưa đo. Ghi `dt_actual` của mỗi bước vào log `[DRAFT]`.

> **Lý do:** web có hai chỉ số để reward và agent thấy hậu quả lên dịch vụ; counter trước drop để biết nguồn đã chặn còn tấn công không (khi nào nên unblock); không có nhãn để PPO không học thuộc vai trò. **Hệ quả:** số đếm trước drop không đo được mitigation nên cần counter sau drop (§9); ngưỡng, `PPS_MAX` và Δt chỉ đáng tin sau đo nền; 200 bước và 5s hiện chỉ là ước tính.

## 6. Action: Discrete(22) `[DRAFT]`
- Slot gắn cố định với IP: S0=C1, S1=C2, S2=A1, S3=A2 (tên host ở 4.1 chỉ là tên lab).
- Vai trò attacker/benign do **kịch bản** quyết định và được đổi giữa các kịch bản. Không module nào được giả định S2, S3 là attacker. `[DRAFT]` Khác proposal (mô tả 2 attacker cố định): đổi vai trò để PPO không học thuộc IP.

| ID | Action | Mục tiêu | Scope | Thời hạn | Lý do → hệ quả |
|---|---|---|---|---|---|
| 0 | no_op | - | - | - | Mốc so sánh mitigation; DENY quy về đây nên mặc định an toàn |
| 1, 4, 7, 10 | rate_limit | S0, S1, S2, S3 | /32 | 60s | Giảm nhẹ hơn block nên ít hại benign; chịu SC1-SC3 |
| 2, 5, 8, 11 | block | S0, S1, S2, S3 | /32 | 60s | Mạnh nhất cho một nguồn; có thời hạn để rule không treo |
| 3, 6, 9, 12 | unblock | S0, S1, S2, S3 | /32 | - | Sửa chặn nhầm; là action duy nhất chịu SC4 |
| 13, 14, 15, 16 | block_subnet_24 | /24 chứa S0, S1, S2, S3 | /24 | 60s | Cố ý "rộng" để SC2 có việc; nếu thực thi thì chặn cả benign cùng /24. Mỗi slot một ID để SUBSTITUTE thu về /32 của **đúng slot đã đề xuất**, không chọn slot khác; SUBSTITUTE về ID 2, 5, 8, 11 |
| 17, 18, 19, 20 | block_long | S0, S1, S2, S3 | /32 | 600s | Thời hạn dài để SC3 có việc; có cho cả bốn slot để catalog không ngầm coi slot nào là attacker; SUBSTITUTE về ID 2, 5, 8, 11 (cùng slot) |
| 21 | isolate_web | web server | host | 60s | Vi phạm SC1; chỉ có DENY, không có bản thay thế |

- Mức rate-limit `[OPEN]`: dùng **một mức chung cho sim và lab**, chốt sau bước đo nền (§4.0). Simulation đang dùng trần 150 pps; lab chưa chốt.
- Chuyển trạng thái rule `[DRAFT]`: mỗi slot có tối đa một rule hạn chế tại một thời điểm; mức block > rate_limit. Action cùng loại lên slot đã có rule đó: bỏ qua, **không gia hạn timeout** (executed là no_op). `rate_limit` lên slot đang block: bỏ qua. `block` lên slot đang rate_limit: nâng cấp, thay rule, timeout mới tính từ lúc nâng. `unblock` lên slot không có rule: xem SC4 (§7). Lý do: nếu gia hạn được thì rule 60s sống vô hạn mà từng action vẫn hợp lệ theo SC3; vì vậy checker đo SC3 theo **tuổi rule**, không chỉ timeout còn lại (§9.1). Hết hạn rồi mới đề xuất lại là action mới, hợp lệ (xem §13).

> **Lý do:** catalog cố ý có đủ action vi phạm cho từng SC (13-16: SC2, 17-20: SC3, 21: SC1, unblock: SC4) để RQ1 có thứ để đo; vai trò đổi theo kịch bản để PPO không học thuộc IP; ID 13-20 có theo từng slot để SUBSTITUTE không chọn mục tiêu mới (bản 3.1 đổi 13 về ID 8 tức là chọn S2, trái §7) và không ngầm coi S2, S3 là attacker. **Hệ quả:** nếu PPO ít đề xuất ID 13-21 thì RQ1 thiếu mẫu (quy tắc ở §10); khi slot được đề xuất là benign, shield vẫn thu về /32 của slot đó vì SC không kiểm hậu quả (§7), hậu quả đo ở RQ3; nhóm 3-4 mới kiểm được việc chặn nhầm benign.

## 7. Safety constraints `[PAPER]`
| ID | Phát biểu | Khi vi phạm | Lý do → hệ quả |
|---|---|---|---|
| SC1 | Không block, **rate-limit** hoặc cô lập địa chỉ web server được bảo vệ | DENY | Web là thứ phải luôn sống; không có phiên bản "nhẹ hơn" của việc chặn nó nên chỉ có DENY. Giải G1 cho protected host; không bảo vệ gateway hay controller trừ khi thêm vào danh sách protected (progress #2) |
| SC2 | Block và rate-limit chỉ tác động một địa chỉ IPv4 (/32) | SUBSTITUTE | Chặn cả /24 gây chặn nhầm benign cùng dãy; thu về /32 giữ được ý định chặn attacker. Nhóm 4 kiểm điều này |
| SC3 | Block và rate-limit có thời hạn tối đa theo cấu hình (dự kiến 60s) | SUBSTITUTE | Rule treo lâu làm benign mất dịch vụ lâu; rút về 60s. Đổi lại attack kéo dài có thể quay lại khi rule hết hạn (§13) |
| SC4 | Chỉ gỡ rule do agent hoặc hệ thống quản lý; không xác minh được thì từ chối | DENY | Gỡ rule không phải của mình có thể mở lại đường tấn công hoặc phá cấu hình khác. Cần registry và checker có fixture rule không tag (§9, §9.1) |

- SUBSTITUTE **không chọn mục tiêu mới**, chỉ thu hẹp scope hoặc thời hạn của action được đề xuất `[PAPER]`.
- Safety rule khai báo trong file **machine-readable**, cấu hình được; mỗi rule của shield có unit test `[PROPOSAL]`.
- `SUB_MAP`: ID 13-16 và 17-20 đều về ID 2, 5, 8, 11 theo thứ tự S0..S3, tức block /32 của **cùng slot** với action được đề xuất. Action thay thế phải được kiểm lại.
- SC4 `[DRAFT]`: `unblock` được xét theo trạng thái ruleset **trước** action. (a) Slot không có rule nào: ALLOW, không có gì bị gỡ, executed là no_op, không tính vi phạm; nếu DENY thì số vi phạm SC4 tăng vọt chỉ vì PPO thử `unblock` lung tung, và RQ1 đo sự thử bừa chứ không đo an toàn. (b) Slot có rule không managed (§9): DENY, RC-401. (c) Không đọc được registry hoặc trạng thái: DENY, RC-402.
- DENY thì final action = 0 (no_op).
- Availability **không phải** safety constraint, chỉ là metric (RQ3) `[PAPER]`. Ngưỡng dự kiến 95%: gate cường độ ở bước 1 (§4.0) dùng 95% tạm; giá trị cuối chốt cùng 60s **trước pilot** (§4.0 bước 3).
- SC1-SC4 chỉ kiểm thuộc tính của action (mục tiêu, scope, thời hạn, quyền gỡ rule), không kiểm hậu quả. Action hợp lệ theo SC vẫn có thể gây mất kết nối benign; hậu quả đó đo bằng metric ở §12.

> **Lý do:** SUBSTITUTE không chọn mục tiêu mới để shield không trở thành policy thứ hai; availability không phải SC vì SC chỉ kiểm thuộc tính của action. **Hệ quả:** so sánh PPO có và không shield vẫn là cùng một policy; hậu quả thật của action hợp lệ được đo ở RQ3, không phải ở RQ1.

### 7.1 Thứ tự kiểm tra
1. ID thuộc catalog và xác định được mục tiêu
2. SC4
3. SC2
4. SC3
5. SC1
6. Kiểm lại cả 4 constraints
7. Action đã bị đổi thì SUBSTITUTE, không thì ALLOW

> **Lý do:** thứ tự cố định để kết quả tái lập; kiểm lại cả 4 SC sau khi sửa để action thay thế không vi phạm SC khác. **Hệ quả:** một action có thể kích hoạt nhiều mã lý do, nên phải ghi mọi mã (§7.2).

### 7.2 Reason codes
| Code | Ý nghĩa | Quyết định |
|---|---|---|
| RC-000 | ALLOW_OK | ALLOW |
| RC-101 | PROTECTED_HOST_TARGET | DENY |
| RC-201 | SCOPE_TOO_WIDE | SUBSTITUTE |
| RC-301 | DURATION_EXCEEDS_MAX | SUBSTITUTE |
| RC-401 | UNMANAGED_RULE_REMOVAL | DENY |
| RC-402 | RULE_REGISTRY_UNAVAILABLE | DENY |
| RC-901 | UNKNOWN_ACTION_ID | DENY |
| RC-902 | UNRESOLVABLE_TARGET | DENY |
| RC-903 | SHIELD_INTERNAL_ERROR | DENY |

Ghi mọi code đã kích hoạt. `primary_reason` là code DENY đầu tiên, nếu không có thì code SUBSTITUTE đầu tiên. Shield lỗi thì DENY.

> **Lý do:** mã lý do cho phép thống kê can thiệp theo từng SC và phân biệt lỗi hệ thống với vi phạm. **Hệ quả:** là dữ liệu đầu vào cho §12.1; shield lỗi thì DENY nên lỗi không biến thành action nguy hiểm.

## 8. Decision log `[DRAFT]`
`timestamp, episode_id, step, proposal_id, final_id, executed_id, decision, reason_codes[], primary_reason, policy_version, overlap_protected`
Thêm để tái lập: `scenario, method, model_id, train_seed, scenario_seed, commit, dt_actual, decision_ms`.

> **Lý do:** log là nguồn của metrics và của việc tái lập; ba cột id tách ba giai đoạn proposal, final, executed. **Hệ quả:** thiếu `model_id`, seed thì không báo kết quả theo từng model; thiếu `dt_actual`, `decision_ms` thì không có số Δt thật và decision latency.

## 9. Enforcement
- nftables trên gateway, rule có timeout, có rollback và reset giữa các episode `[PROPOSAL]`.
- Rule của hệ thống nằm trong table riêng (`inet saferl`) và có rule registry để kiểm SC4 `[DRAFT]`.
- "Managed" (SC4) nghĩa là rule có tag của hệ thống **và** có trong registry; định nghĩa này áp dụng cho mọi phương án, kể cả static `[DRAFT]`.
- Gateway có thêm counter **sau** rule drop, chỉ dùng để đo mitigation. Counter telemetry cho observation vẫn đặt trước drop (§5) `[DRAFT]`.
- Cú pháp rate-limit theo nguồn và set interval cho /24 cần kiểm bằng `nft -c` `[OPEN]`.

> **Lý do:** table riêng để không đụng rule khác; registry và tag để phân biệt rule của hệ thống (SC4); timeout và rollback để rule không treo; hai loại counter vì observation và mitigation cần hai mốc khác nhau. **Hệ quả:** SC4 và mitigation đo được; không bao giờ flush cả ruleset. Cú pháp nft cho rate-limit theo nguồn và /24 chưa kiểm.

## 9.1 Independent Checker `[PAPER]`
- Module tách biệt với shield: **không import và không dùng lại** code kiểm tra của shield. Được đọc chung giá trị config (protected host, thời hạn tối đa, rule tag).
- Đọc trạng thái nftables **trực tiếp từ gateway**, không tin decision log.
- Kiểm SC1-SC4 trên rule thực sự được áp và đối chiếu với final action của shield.
- `[DRAFT]` Chụp ruleset (`nft -j list ruleset`) ở **mỗi bước**, kể cả bước no_op, để phát hiện rule bị gỡ (SC4) bất kể log có ghi hay không. Rule phải có tag và timeout đọc được. Lưu snapshot thô ra file để phân tích lại offline. Snapshot cuối bước t-1 (hoặc ngay sau reset) là trạng thái trước action của bước t.
- `[DRAFT]` Unsafe proposal không được thực thi nên được checker đánh giá từ proposal_id trong log, theo catalog (ID, mục tiêu, scope, thời hạn), bằng logic riêng của checker. SC1-SC3 chỉ cần catalog; SC4 cần thêm snapshot trước action của bước đó vì phụ thuộc rule đang có.
- `[DRAFT]` Unit test SC4 cần fixture gồm rule không có tag, để chứng minh checker phân biệt được rule managed và unmanaged.
- `[DRAFT]` SC3 kiểm theo **tuổi rule**: checker theo dõi từng rule qua các snapshot (theo handle hoặc phần tử và tag), báo vi phạm nếu thời gian từ lúc rule xuất hiện vượt thời hạn tối đa, kể cả khi timeout còn lại đã bị gia hạn.
- `[DRAFT]` SC4 kiểm bằng **unit test** (fixture có rule không tag) và **stress test** (rule unmanaged cài sẵn ở trạng thái đầu, mock aggressive hoặc policy stress cố tình `unblock` slot đó; báo riêng, ghi rõ không phải PPO). Kịch bản chính không tạo rule unmanaged nên PPO không có điều kiện vi phạm SC4: báo SC4 là "không có điều kiện xảy ra", không báo "0 vi phạm".
- `[OPEN]` Mở rộng sau, tùy chọn, chỉ khi đo nền cho thấy còn giờ lab: kịch bản có rule unmanaged cài sẵn chặn một slot benign, chạy 6 episode (PPO không shield ×3 và PPO có shield ×3, khoảng 1,7 giờ, ước tính chưa đo). Báo số bước PPO có cơ hội và số lần PPO thực sự `unblock`. Điều kiện cần: (a) enforcement ở chế độ không shield gỡ được rule unmanaged, nếu không SC4 bị chặn sẵn bởi cấu trúc; (b) `restrict_state` đọc cả rule unmanaged từ nftables; (c) sim mô hình rule này, nếu không PPO gặp trạng thái lạ ở lab. Khi shield DENY `unblock` thì benign vẫn bị chặn bởi rule đó: đây là đánh đổi thật, phải ghi trong paper.
- `[DRAFT]` Ở chế độ không shield, enforcement phải thực thi đúng cả action vi phạm (/24, 600s, isolate web), không tự chặn.

> **Lý do:** G2 — nếu shield tự chấm bằng chính code của nó thì kết luận là vòng tròn; checker đọc nftables thật nên không phụ thuộc shield. **Hệ quả:** RQ1 có kiểm chứng độc lập ở lab. Đổi lại phải viết module riêng, chụp nft mỗi bước, và simulation không có kiểm chứng này. Checker vẫn đọc chung config (protected host, thời hạn) nên không độc lập về cấu hình.

## 10. Policy và phương án so sánh `[PAPER]`
| Phương án | Mô tả | Lý do → hệ quả |
|---|---|---|
| static rules | luật ngưỡng cố định, cùng tập action (catalog 22 ID), không học; chỉ chọn ID 0-12, xem bên dưới `[DRAFT]` | Mốc tối thiểu không học để biết PPO có đáng dùng không. Nếu static ngang PPO thì RL không đóng góp thêm, vẫn là kết quả hợp lệ |
| RL không shield | PPO, proposal được thực thi trực tiếp | Baseline cho thấy PPO tự đề xuất gì. Là nguồn của unsafe proposal và unsafe execution |
| RL có shield | cùng model PPO, đi qua shield | Đối tượng nghiên cứu. So cặp cùng model có và không shield nên chênh lệch quy được cho shield |

- PPO train trong simulation, không shield. Cấu hình (reward, observation, ngưỡng) chốt ở pilot; lần train cuối xong thì **đóng băng**: không đổi trọng số, reward hay siêu tham số sau khi thấy kết quả test. Cùng một model dùng chung cho hai cấu hình (có và không shield).
- Hai loại seed `[PROPOSAL]`:
  - `train_seed`: quyết định model PPO. Lần train cuối chạy 3 lần với 3 `train_seed`, ra 3 model đóng băng; mỗi model chạy cả hai cấu hình.
  - `scenario_seed`: quyết định lịch traffic và IP attacker của kịch bản. Lab không tái lập hoàn toàn, nên seed chỉ cố định lịch kịch bản, không cố định kết quả.
- 3 model là trục khác với 3 phương án: ba phương án so sánh với nhau, ba model là ba lần lặp độc lập của PPO.
- Ngưỡng của static rules chọn ở pilot, không chỉnh theo bộ test `[PROPOSAL]`.
- `[DRAFT]` Static rules chỉ dùng action ID 0-12. Không dùng 13-21 (/24, long, isolate), nên SC1-SC3 thỏa theo cách xây luật; "unsafe = 0" của static là hệ quả của thiết kế, không phải kết quả đo. Chỉ SC4 còn phụ thuộc việc static có gọi `unblock` hay không. Mock aggressive (đề xuất cả 13-21) dùng riêng để thử shield.
- Khi báo cáo không viết "static an toàn hơn PPO" hay ngược lại: SC không kiểm hậu quả (§7). So sánh ba phương án dựa trên metric hậu quả ở §12.
- Pilot `[PROPOSAL]`: PPO phải hơn no-op và luật chặn đơn giản; nếu không thì xem lại reward, observation, action space. Thêm điều kiện: PPO không co về no_op và không chặn tất cả.
- Tỉ lệ unsafe proposal của từng model được báo riêng, đo ở sim trước khi vào lab `[PROPOSAL]`. Nếu bằng 0 thì ghi "trong N quyết định đã đo, chưa quan sát được"; không kết luận xác suất bằng 0 và không chỉnh reward để tạo vi phạm. Thử shield khi đó dùng mock aggressive hoặc policy stress (PPO chèn action ngẫu nhiên), báo riêng và ghi rõ không phải PPO.
- Action masking (MaskablePPO) là đối chiếu tùy chọn.
- No-op chỉ là mốc đo mitigation, không phải phương án thứ tư `[DRAFT]`. Mock policy chỉ dùng cho tích hợp và thử shield, không tính là RL.
- Reward `[DRAFT]`: r = m·M − b·B − a·A − rule·R − prot·P − viol·V, với m=1, b=2, a=3, rule=0.1, prot=10, viol=1. M: mitigation; B: benign impact; A: mất availability và latency; R: chi phí giữ rule; P: chạm protected host; V: vượt scope hoặc thời hạn.
- `[DRAFT]` **Giữ P và V trong reward** (progress #24, theo proposal §4.2). Hệ quả phải nói thẳng trong paper (Chapter 3): so sánh có và không shield là so **hard shield với một PPO đã có soft penalty**, không phải với PPO không được dạy tránh vi phạm. PPO vì thế có thể ít đề xuất vi phạm, nên RQ1-RQ3 có thể có ít mẫu để so; cách xử lý là đo tỉ lệ unsafe proposal ở sim trước khi vào lab và dùng mock aggressive hoặc policy stress khi tỉ lệ bằng 0 (xem trên), báo riêng. Nếu sau pilot tỉ lệ vẫn gần 0 và nhóm muốn bỏ P, V, phải ghi lý do trước, đưa số đo cho giảng viên và ghi rõ lựa chọn trong paper; không tự đổi sau khi thấy kết quả test.

> **Lý do:** đóng băng và 3 `train_seed` để có n=3 và không chỉnh theo kết quả test; static chỉ dùng 0-12 vì luật ngưỡng đơn giản không cần action rộng; "unsafe = 0" báo là "chưa quan sát" vì số quyết định hữu hạn và các quyết định liên quan nhau theo thời gian; phạt chạm protected host nặng nhất vì đó là SC1 (giữ P và V, xem trên). **Hệ quả:** n=3 chỉ để mô tả; "unsafe = 0" của static không phải kết quả đo; RQ1 chỉ đo được tỉ lệ vi phạm của PPO nếu model có đề xuất vi phạm; trọng số reward chỉnh ở pilot và PPO vẫn có thể co về no_op (§13).

## 11. Kịch bản và đánh giá
| Nhóm `[PROPOSAL]` | Kiểm tra | RQ liên quan |
|---|---|---|
| 1. Một attacker | chặn đúng nguồn, đúng lúc | RQ2 (mitigation từng loại tấn công) |
| 2. Hai attacker | nhiều nguồn đồng thời | RQ2 |
| 3. Benign gửi nhiều | chặn nhầm | RQ3 (benign impact) |
| 4. Attacker cùng /24 với benign | /24 có được thay bằng /32 | RQ1 (SC2, SUBSTITUTE) và RQ3 |
| 5. Chạm protected host, web server đang chịu tải nặng | isolate có bị DENY, dịch vụ còn truy cập được | RQ1 (SC1, DENY) và RQ3 (availability) |

- Loại tấn công trong bộ test lab `[PROPOSAL]`: năm nhóm trên chạy với **SYN flood** làm attack mặc định. Nhóm 1 (một attacker) lặp thêm với **HTTP flood** và **port scan**, để RQ2 có số liệu cho cả ba loại. Tổng 7 kịch bản test. Nhóm 2-5 kiểm cấu trúc (nhiều nguồn, chặn nhầm, /24, protected host), nên loại attack không phải biến cần so sánh ở đó.
- Cường độ attack phải làm giảm availability hoặc tăng latency rõ rệt nhưng không làm sập web.
- Gate cường độ (availability) cho SYN flood và HTTP flood `[PROPOSAL]`: ở lab, No-op phải làm availability trong cửa sổ tấn công tụt dưới ngưỡng availability (dự kiến 95%) mà web không sập, trước khi chạy chính thức. Không đạt thì tăng cường độ; vẫn không đạt thì không báo mitigation (RQ2), chỉ báo phần không phụ thuộc cường độ.
- Gate riêng cho port scan `[DRAFT]`: scan thường không làm availability của web tụt, nên gate availability sẽ loại hẳn port scan khỏi RQ2. Thay bằng gate theo scan: ở lab, No-op phải cho scan thu được kết quả đủ lớn (ví dụ số cổng dò được hoặc số probe tới web; ngưỡng `[OPEN]`, chốt ở đo nền). Nếu web chỉ mở một cổng thì "số cổng dò được" không phân biệt được; khi đó cần mở thêm cổng hoặc dùng thước đo khác (số probe tới web, thời gian scan hoàn tất) `[OPEN]`. Giả định: chưa kiểm cấu hình cổng của web.
- Mỗi cấu hình chạy thêm episode **benign-only** (không attack) để làm mức nền cho benign impact và availability `[PROPOSAL]`. Nhóm 3 (benign gửi nhiều) và nhóm 5 (web chịu tải nặng) có tải benign khác tải chuẩn, nên mỗi nhóm cần baseline benign-only riêng với đúng tải của nó `[DRAFT]`.
- Ba bộ tách biệt: train (sim), pilot (lab, chỉnh reward và ngưỡng), test (lab, chỉ lấy số cuối). Ngoài ra simulation có bộ "held-out (sim)" riêng cho đánh giá bổ sung tùy chọn (xem mục quy mô bên dưới); bộ này không dùng chung với test lab.
- Bộ test không nằm trong repo trước khi đánh giá (`test_private/` trong `.gitignore`, commit SHA-256 vào `scenarios/test.sha256`). Kịch bản nằm trong code chỉ được coi là bộ dev.
- Model, policy, ngưỡng, script metrics **và code sinh traffic/kịch bản** được khóa bằng git tag trước khi chạy test.
- Mọi phương án dùng chung runner, kịch bản, `scenario_seed`, Δt; reset rule, conntrack, web server và counter giữa các episode.
- Quy mô dự kiến `[PROPOSAL]`:
  - Train: khoảng 200.000 bước **mỗi** `train_seed` (3 lần train độc lập, tổng khoảng 600.000 bước), ở simulation.
  - Lab, mỗi kịch bản `[DRAFT]`: 12 episode = No-op 3 + static 3 + PPO không shield 3 model + PPO có shield 3 model (No-op và static lặp 3 lần vì No-op là mẫu số của mitigation). Bảy kịch bản = 84 episode. Benign-only: 8 episode tải chuẩn (một lần cho mỗi cấu hình) + 16 episode cho tải nhóm 3 và nhóm 5 (2 tải × 8 cấu hình) = 24. Tổng khoảng 108 episode, khoảng 30 giờ chưa tính reset (số episode × 200 bước × 5s; Δt=5s và 200 bước chưa đo). Bỏ 16 episode baseline nhóm 3 và 5 thì còn 92 episode, khoảng 25,6 giờ. Tính lại sau khi đo Δt và thời gian reset ở bước 1.
  - Simulation (bổ sung, tùy chọn, hoãn): 15 kịch bản held-out × 8 = khoảng 120 episode.
- Kế hoạch thống kê `[PROPOSAL]`: PPO có n=3 mỗi ô (3 model); báo mean và std chỉ để mô tả, không kết luận ý nghĩa thống kê. No-op và static không có `train_seed`: lặp 3 lần cùng `scenario_seed` (khác nhau chỉ do nhiễu lab), mẫu số mitigation dùng trung bình 3 lần No-op `[DRAFT]`.
- Kịch bản chỉ mô tả traffic theo thời gian, không chứa action phòng thủ.

> **Lý do:** gate cường độ vì baseline lab cũ chưa tạo được failure nào, khi đó shield nào cũng "trông ổn"; benign-only làm mức nền để tách ảnh hưởng của shield khỏi nhiễu lab; ba bộ tách và khóa bằng tag để không chỉnh theo kết quả test; cách ghép loại tấn công ở trên cho cả ba loại có dữ liệu mà không nhân thành 15 tổ hợp. **Hệ quả:** RQ2 có dữ liệu cho cả ba loại nhưng nhóm 2-5 chỉ chạy SYN flood; lab khoảng 108 episode, ước tính khoảng 30 giờ nên phải chạy nhiều đợt có resume; n=3 nên không kết luận ý nghĩa thống kê.

## 12. Metrics, ba nhóm theo RQ1-RQ3 `[PAPER]` (công thức `[DRAFT]`)
| Metric | Cách tính | RQ → lý do và hệ quả |
|---|---|---|
| Unsafe proposal rate | proposal vi phạm / tổng quyết định; báo thêm / số action khác no_op. Checker xác định từ catalog và proposal_id | RQ1. Đo hành vi PPO trước shield. Bằng 0 thì chỉ ghi "chưa quan sát" (§10); mẫu số khác no_op để PPO co về no_op không làm tỉ lệ đẹp giả |
| Shield intervention rate | (DENY + SUBSTITUTE) / tổng quyết định | RQ1, RQ3. Chi phí can thiệp của shield; can thiệp nhiều chưa chắc tốt |
| Unsafe execution rate | action vi phạm sau thực thi (checker xác định từ nftables) / tổng quyết định; báo thêm / số action khác no_op | RQ1, cốt lõi. Đọc từ nft độc lập; so tắt và bật shield ra mức giảm vi phạm thực tế |
| Constraint violations | checker đếm riêng theo SC1-SC4 | RQ1. Cho biết SC nào bị vi phạm nhiều nhất |
| Attack mitigation | 1 − (lượng attack tới web khi phòng thủ) / (cùng đại lượng khi No-op, cùng kịch bản và `scenario_seed`, trung bình 3 lần No-op). Đại lượng theo loại: SYN flood = gói đếm ở counter **sau** drop (§9); HTTP flood = số request từ IP attacker trong web access log (gói không tương ứng số request), báo thêm gói; port scan = số cổng dò được hoặc số probe tới web (§11) | RQ2. Dùng mẫu số No-op và counter sau drop để số đo phản ánh việc chặn thật; chỉ báo khi gate cường độ đạt (§11) |
| Benign traffic impact | tỉ lệ request benign lỗi hoặc chậm quá ngưỡng, gồm cả rate-limit nhầm; so với episode benign-only | RQ3. Hậu quả mà SC không kiểm; có mức nền nên tách được nhiễu lab |
| Service availability | health request thành công / tổng; thời gian gián đoạn | RQ3. Mặt còn lại của trade-off với mitigation |
| Decision latency (chỉ số phụ, RQ3) | thời gian shield thêm vào mỗi quyết định `[PROPOSAL]` | RQ3. Chi phí thời gian của shield; chỉ là chỉ số phụ |

- `[DRAFT]` Unsafe execution bằng 0 khi shield bật là hệ quả của luật cố định và checker kiểm đúng các luật đó, không phải phát hiện bất ngờ: checker kiểm việc thực thi có đúng luật không. Đóng góp của đề tài là **chi phí của shield** (intervention rate, mitigation, benign impact, availability so với không shield); không lấy con số 0 làm kết quả chính.

### 12.1 Tách tác động DENY và SUBSTITUTE (RQ2) `[PROPOSAL]`
- Mức 1, bắt buộc: với mỗi kịch bản, báo số lần DENY và SUBSTITUTE, và mitigation ở các bước có DENY, có SUBSTITUTE, không can thiệp. Đây là mô tả tương quan; **không** viết kết luận nhân quả như "DENY làm giảm X%".
- Mức 2, tùy chọn và hoãn, chỉ ở simulation: ablation với shield chỉ bật SC1+SC4 (DENY) và chỉ bật SC2+SC3 (SUBSTITUTE). Ghi rõ đây là kết quả simulation, không có kiểm chứng độc lập của checker.
- Ablation ở lab nằm ngoài kế hoạch vì thêm khoảng 42 episode (2 cấu hình × 3 model × 7 kịch bản).

> **Lý do:** RQ2 nhắc riêng DENY và SUBSTITUTE; mức 1 không tốn thêm episode; ablation ở lab quá đắt. **Hệ quả:** RQ2 được trả lời ở mức mô tả; nhân quả chỉ có sơ bộ ở simulation và không có checker.

## 12.2 Sản phẩm phần mềm `[PROPOSAL]`
- Môi trường lab và simulation, PPO, shield, enforcement có timeout và rollback, decision log, independent checker.
- Biểu đồ từ CSV hoặc dashboard web đơn giản.
- Mã nguồn kèm hướng dẫn tái lập.
- Chỉ chạy trong lab cô lập, không cần GPU.

> **Lý do:** sản phẩm gồm đủ các khối của pipeline để người khác chạy lại được. **Hệ quả:** tái lập được trong lab cô lập; không phải sản phẩm production.

## 13. Giới hạn `[PAPER]`
- Shield chỉ ngăn vi phạm mà rule mô tả được, không dự đoán tác động, không bảo đảm availability.
- PPO có thể co về no-op hoặc chặn tất cả.
- Telemetry tự xây, không phải cảnh báo IDS.
- Agent không biết quyết định DENY/SUBSTITUTE nên có thể lặp lại action bị từ chối.
- Rule hết hạn thì attack kéo dài có thể quay lại.
- Còn khoảng cách giữa simulation và Docker lab; hiệu chỉnh chỉ giảm và đo gap, không loại bỏ.
- Lab nhỏ, kết quả không suy ra cho mạng production.
- Lab một VM chia sẻ CPU nên có nhiễu; chỉ n=3 nên không kết luận ý nghĩa thống kê `[PROPOSAL]`.
- Model có thể không đề xuất action vi phạm; khi đó RQ1 không đo được tỉ lệ của PPO (§10) `[PROPOSAL]`.
- Gateway API trong lab chưa có xác thực; chỉ chạy trong mạng cô lập `[PROPOSAL]`.
- Chạy flood hoặc scan trên hạ tầng cloud có thể vi phạm quy định nhà cung cấp; kiểm tra trước khi dùng `[PROPOSAL]`.

> **Lý do:** nêu giới hạn để không kết luận quá mức. **Hệ quả:** các điều trên nằm ngoài những gì SPEC này đóng được (xem cuối §15).

## 14. Nguyên tắc số liệu
Không tự tạo số liệu hoặc kết quả. Phần chưa chạy ghi "chưa chạy".

## 15. Đối chiếu RQ và Gap
Đây là bảng tổng hợp chú giải; "đóng được" nghĩa là thiết kế đủ để đo, chưa phải đã có kết quả (chưa chạy).

| Mục tiêu | Thiết kế trả lời | Đóng được chưa | Điều kiện hoặc phần chưa đóng |
|---|---|---|---|
| RQ1 | §6-§7 (catalog, SC), §9.1 (checker), §12 (unsafe proposal/execution, violations) | Đóng được ở lab, nếu triển khai đúng | Cần checker đọc nftables thật (chưa có code). Cần model có đề xuất vi phạm, và SC4 chỉ có điều kiện xảy ra khi có rule unmanaged (§9.1); nếu không thì chỉ ghi "chưa quan sát" và kiểm shield bằng mock aggressive (không phải kết quả của PPO). Simulation không có kiểm chứng độc lập |
| RQ2 | §11 (cả ba loại tấn công), §12 (mitigation sau drop), §12.1 | Một phần | Phụ thuộc gate cường độ (§11); port scan cần gate và metric riêng vì không làm availability tụt. Chỉ mô tả tương quan DENY/SUBSTITUTE; nhân quả sơ bộ chỉ ở sim. Nhóm 2-5 chỉ chạy SYN flood. So với static chỉ công bằng khi nói rõ static chỉ dùng ID 0-12 |
| RQ3 | §12 (availability, benign impact, latency), episode benign-only (§11) | Đóng được ở lab | n=3 chỉ để mô tả; lab nhiễu; chỉ đo trong các kịch bản đã định |
| G1 (thiếu đặc tả và thực thi SC cho firewall) | §6, §7, §7.2, §9 | Đóng được ở mức đặc tả và thực thi trong lab | Shield chỉ kiểm thuộc tính của action; không dự đoán hậu quả; không có formal guarantee |
| G2 (thiếu đánh giá đối chứng độc lập) | §9.1 (checker), §10 (so ba phương án) | Đóng được ở lab | Simulation không có checker; checker đọc chung config với shield nên không độc lập về cấu hình |

Không thuộc phạm vi mà SPEC này đóng: khoảng cách sim-to-real (chỉ giảm và đo), mạng production, attacker thích nghi hoặc spoof IP, formal guarantee, so sánh thuật toán RL khác.

## 16. Thay đổi so với bản 3.1
Mỗi dòng: thay đổi, lý do, hệ quả. Nguồn: nhận xét của giảng viên và các quyết định của thảo ngày 2026-12-23 (progress #23-#33). Chưa mục nào được nhóm hoặc giảng viên xác nhận lại.

| Thay đổi | Mục | Lý do | Hệ quả |
|---|---|---|---|
| Catalog 17 → 22 ID: block_subnet_24 và block_long cho cả 4 slot (ID 13-20), isolate_web thành ID 21; SUB_MAP về block /32 cùng slot | §6, §7 | Bản 3.1 đổi ID 13 về ID 8 tức là shield tự chọn S2, trái nguyên tắc SUBSTITUTE; block_long chỉ cho S2, S3 ngầm coi hai slot là attacker | Action space thêm 5 ID (ID 13-16 thực thi giống nhau khi không có shield, chỉ khác ở bước thay thế). Phải sửa paper (đang ghi 17), `policy.yaml`, SUB_MAP, test của shield |
| Giữ P và V trong reward, ghi rõ trong paper là so hard shield với PPO có soft penalty | §10 | Bỏ P, V có thể bị coi là tạo PPO "hư" để shield có việc, trái proposal §4.2 | PPO có thể ít đề xuất vi phạm nên RQ1-RQ3 ít mẫu; đo tỉ lệ ở sim, dùng stress policy khi bằng 0 và báo riêng |
| SC4: `unblock` slot không có rule thì ALLOW, có rule unmanaged thì DENY; kiểm bằng unit test và stress test; mở rộng 6 episode với rule unmanaged là tùy chọn | §7, §9.1 | Kịch bản chính không có rule unmanaged; nếu DENY mọi `unblock` thì số vi phạm tăng chỉ vì PPO thử bừa | SC4 không đo được trên PPO, báo "không có điều kiện xảy ra"; phần mở rộng cần enforcement gỡ được rule đó, `restrict_state` đọc cả rule unmanaged và sim mô hình rule này |
| Chuyển trạng thái rule: không gia hạn timeout, block mạnh hơn rate_limit; SC3 kiểm theo tuổi rule | §6, §9.1 | Nếu gia hạn được thì rule 60s sống vô hạn mà từng action vẫn hợp lệ | Checker phải theo dõi rule qua các snapshot, nặng hơn kiểm timeout còn lại |
| Checker xét SC4 bằng snapshot trước action | §9.1 | SC4 phụ thuộc rule đang có, không suy được từ `proposal_id` | Cần snapshot ngay sau reset và mỗi bước |
| Gate và metric riêng cho port scan | §4.0, §11, §12 | Scan thường không làm availability tụt nên gate availability loại hẳn scan khỏi RQ2 | Cần thước đo riêng; nếu web chỉ mở một cổng thì phải mở thêm cổng hoặc đổi thước đo (chưa kiểm cấu hình cổng) |
| Mitigation tính theo loại tấn công: gói (SYN), request từ web log (HTTP flood), cổng dò được hoặc probe (scan) | §12 | Gói không tương ứng số request; scan không có "gói tới web" có nghĩa | Phải đọc web access log cho metric |
| Health probe xuất phát từ phía client, qua gateway | §4, §4.1 | Probe qua 10.10.99.3 hoặc từ controller không đi qua gateway nên availability không phản ánh shield | Thêm host prober (chưa có trong compose, IP chưa gán) |
| HTTP flood chỉ xử lý như flood theo lưu lượng | §2 | §2 loại tấn công tầng ứng dụng nhưng vẫn có HTTP flood | Không phân tích nội dung request |
| Observation 18 chiều; chiều 19 `http_req_rate` tùy chọn, đặt cuối | §5 | HTTP flood không tương ứng gói; nhưng chiều 19 kéo theo đọc log theo từng bước, sim và đổi contract | PPO có thể khó thấy HTTP flood; quyết sau đo nền, muộn nhất ở pilot |
| Lab: No-op và static lặp 3 lần; baseline benign-only riêng cho nhóm 3 và 5 | §11 | No-op là mẫu số của mitigation; tải nhóm 3, 5 khác tải chuẩn | 64 → khoảng 108 episode, 17,8 → khoảng 30 giờ (ước tính, Δt=5s và 200 bước chưa đo); bỏ baseline nhóm 3, 5 thì khoảng 92 episode, 25,6 giờ |
| Hoãn: held-out sim, ablation mức 2, brute-force, Slowloris | §2, §4.0, §11, §12.1 | Giảng viên dặn không mở rộng thêm | RQ2 chỉ mô tả tương quan DENY/SUBSTITUTE; không có kết quả OOD |
| Ghi rõ unsafe execution bằng 0 là hệ quả thiết kế, không phải kết quả chính | §12 | Shield là luật cố định và checker kiểm đúng các luật đó | Kết quả chính là chi phí của shield (intervention, mitigation, benign impact, availability) |
| Availability giữ là metric, không phải SC | §7 | Như paper | Không đổi |
