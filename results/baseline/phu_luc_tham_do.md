# Phụ lục: số đo thăm dò đã gỡ khỏi `config/experiment.yaml`

Chuyển nguyên văn từ `docs/do-nen.md` (nay gộp vào `docs/design-system.md`). Thông số và căn cứ đã chốt ở `docs/design-system.md` mục 2 và 7.

Không phải mức chốt, không phải số RQ, code không đọc. Giữ nguyên văn khối YAML cũ. Code `run_brute_force`, `run_shrew` nhắc trong các khối này đã xóa (#37); chỉ còn số đo.

## measured.attack.brute_force và brute_force_two_attackers (dưới `measured.attack`)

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

## oob_shrew_probe, oob_ack_flood_probe, oob_conn_churn_probe (OOD, không phải số RQ)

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

## cpu_sweep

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

## grid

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
