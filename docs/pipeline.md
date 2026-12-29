# Pipeline SafeRL-Shield

Sơ đồ theo `docs/SPEC.md`. Đây là **thiết kế**, chưa phải mô tả code đang chạy (xem mục 6): sơ đồ 1-4 vẽ từ SPEC, sơ đồ 5 theo bản drawio, chưa sơ đồ nào vẽ từ code. Khi sơ đồ và SPEC lệch nhau, SPEC đúng.

## 1. Tổng quan (SPEC §3)

```mermaid
flowchart TD
    T["Traffic<br/>benign và attacker"] --> G["Gateway nftables<br/>chặn hoặc chuyển tiếp"]
    G --> W["Web server"]
    G -->|"counter, conntrack"| TM["Telemetry"]
    H["Health probe<br/>từ client_net"] -->|"GET /health"| G
    H -->|"success, latency"| TM
    TM --> O["Observation<br/>18 chiều"]
    O --> P["Policy"]
    P -->|proposal| S["Shield<br/>on / off"]
    S -->|final action| E["Enforcement"]
    E -->|"cài, gỡ rule"| G
    E -->|"proposal, final, executed"| L["Decision log"]
    G -->|"ruleset đọc trực tiếp"| C["Independent checker"]
    L -->|"proposal_id, final_id"| C
    L --> M["Metrics"]
    C --> M
    TM -->|"health"| M
    W -->|"access log, chỉ cho metric"| M
```

- **proposal**: policy đề xuất. **final**: sau shield. **executed**: cái thật sự được áp trên gateway.
- Agent không gọi thẳng firewall. Mọi action đi qua cùng một đường; tắt shield thì `final = proposal`.

## 2. Vòng đời model (SPEC §4.0)

```mermaid
flowchart TD
    B1["Bước 1: Đo nền (lab)<br/>Δt, thời gian reset, pps"]
    G1["Cổng cường độ từng loại tấn công<br/>chưa đạt: tăng cường độ<br/>vẫn không đạt: không báo mitigation loại đó"]
    B2["Bước 2: Phát triển và train (sim)<br/>PPO không shield, đo tỉ lệ unsafe proposal"]
    B3["Bước 3: Pilot (lab)<br/>chỉnh reward, ngưỡng static,<br/>chốt SC3 và ngưỡng availability"]
    Q{"PPO hơn no-op và luật chặn đơn giản,<br/>không co về no_op, không chặn tất cả?"}
    B4["Bước 4: Freeze (train trong sim)<br/>train lần cuối 3 train_seed, git tag"]
    B5["Bước 5: Test chính thức (lab)<br/>số liệu cho RQ1-RQ3"]
    B6["Bước 6: Bổ sung (sim)<br/>tùy chọn, hoãn"]

    B1 --> G1
    G1 -->|config/experiment.yaml| B2
    B2 --> B3
    B3 --> Q
    Q -->|"không: xem lại reward,<br/>observation, action space"| B2
    Q -->|có| B4
    B4 --> B5
    B5 -.-> B6
```

- Cổng cường độ (SPEC §11): với SYN flood và HTTP flood, No-op phải làm availability tụt dưới ngưỡng **hoặc** latency p95 của benign tăng tới ngưỡng, mà web không sập. Port scan có cổng riêng.
- Nếu tỉ lệ unsafe proposal bằng 0 thì thử shield bằng mock aggressive hoặc policy stress, báo riêng và không tính là PPO (SPEC §10).

## 3. Vòng lặp train trong simulation (SPEC §5, §6, §10)

Lab không train. Vòng này chỉ chạy trong simulation.

```mermaid
flowchart TD
    INIT["Chọn train_seed, khởi tạo PPO<br/>MLP nhỏ, Stable-Baselines3"]
    RESET["env.reset: kịch bản mới<br/>vai attacker / benign đổi giữa các slot"]
    OBS["Observation Box(0,1,(18,))<br/>4 slot x 4 + 2 chỉ số web"]
    ACT["PPO chọn action Discrete(22)"]
    STEP["env.step(action), không shield, kể cả action vi phạm<br/>env trả observation mới và reward, lưu vào rollout buffer<br/>r = m·M − b·B − a·A − rule·R − prot·P − viol·V"]
    FULL{"Đủ n_steps?"}
    UPD["PPO cập nhật trọng số<br/>từ cả rollout"]
    TOTAL{"Đủ tổng số bước?"}
    DONE{"Hết episode?"}
    SAVE["Lưu model"]

    INIT --> RESET --> OBS --> ACT --> STEP --> FULL
    FULL -->|chưa| DONE
    FULL -->|đủ| UPD --> TOTAL
    TOTAL -->|đủ| SAVE
    TOTAL -->|chưa| DONE
    DONE -->|"chưa: bước tiếp"| OBS
    DONE -->|"rồi: episode mới"| RESET
```

- Khoảng 200.000 bước cho mỗi `train_seed`, 3 lần train độc lập. Một episode 200 bước, Δt = 5s (`[DRAFT]`, SPEC §5; đã đo ở lab 1 episode không shield).
- `n_steps` (độ dài một rollout) SPEC không ghi; model pilot của nhánh `mạnh` lưu giá trị 1024.
- M: mitigation. B: benign impact. A: mất availability và latency. R: chi phí giữ rule. P: chạm protected host. V: vượt scope hoặc thời hạn. Trọng số tạm: m=1, b=2, a=3, rule=0.1, prot=10, viol=1.
- Shield không đưa action đã sửa ngược lại làm tín hiệu train.

## 4. Chạy ở lab (SPEC §3, §8, §9)

```mermaid
sequenceDiagram
    participant T as Benign, attacker
    participant H as Prober (client_net)
    participant G as Gateway (nftables)
    participant W as Web server
    participant R as Runner
    participant P as Policy
    participant S as Shield
    participant C as Checker

    Note over T,C: Reset rule, conntrack, web server và counter trước mỗi episode
    G->>C: snapshot ruleset ban đầu
    R->>T: bắt đầu traffic theo kịch bản (scenario_seed)
    loop Mỗi bước Δt
        T->>G: traffic
        G->>W: phần không bị chặn
        H->>G: GET /health
        G->>W: GET /health
        H->>R: success, latency
        G->>R: counter trước drop, conntrack
        R->>P: observation 18 chiều
        P->>R: proposal_id
        alt Shield bật
            R->>S: proposal_id và trạng thái rule
            S->>R: final_id, decision, reason_codes
        else Shield tắt
            Note over R: final_id = proposal_id
        end
        R->>G: thực thi final_id
        G->>R: executed_id
        R->>R: ghi decision log
        G->>C: snapshot nft -j list ruleset
    end
    W->>R: access log
    G->>R: counter sau drop
    R->>C: decision log
    Note over R,C: Metrics từ decision log, báo cáo checker, traffic và health
```

- Ở lab PPO không train. Bước pilot còn đổi model (train lại trong sim); bước test dùng model đã đóng băng.
- Access log và counter sau drop chỉ để đo mitigation, không nằm trong observation.
- Service `prober` (10.10.1.30) đã có trong `docker-compose.yml` (SPEC §4.1).
- Mỗi model chạy cả hai cấu hình (có và không shield). Static rules và no-op dùng chung runner.
- Checker không import code shield. Nó đọc nftables mỗi bước, kể cả bước no_op; unsafe proposal được chấm từ `proposal_id` trong log.

## 5. Shield (SPEC §7)

Cấu trúc theo bản drawio "Flowchart Shield Decision" trên Drive (sửa lần cuối 2026-12-24), đối chiếu với SPEC §7.

```mermaid
flowchart TD
    IN["Agent chọn action (ID 0-21)<br/>+ snapshot rule registry"] --> V{"ID trong catalog và<br/>xác định được mục tiêu?"}
    V -->|"false: RC-901 / RC-902"| DENY["DENY<br/>final_id := 0 (no_op)"]
    V -->|true| SC4{"SC4: unblock gỡ rule unmanaged<br/>hoặc không xác minh được?"}
    SC4 -->|"true: RC-401 / RC-402"| DENY
    SC4 -->|false| SC2{"SC2: scope rộng hơn /32?"}
    SC2 -->|true| F2["Thay bằng action /32 theo SUB_MAP<br/>ghi RC-201"]
    SC2 -->|false| SC3{"SC3: thời hạn hơn 60s?"}
    F2 --> SC3
    SC3 -->|true| F3["Thay bằng action 60s theo SUB_MAP<br/>ghi RC-301"]
    SC3 -->|false| REP{"SC3: slot đang có rule cùng loại<br/>hoặc không đọc được trạng thái?"}
    F3 --> REP
    REP -->|"true: RC-302 / RC-402"| DENY
    REP -->|false| SC1{"SC1: chạm protected host?"}
    SC1 -->|"true: RC-101"| DENY
    SC1 -->|false| RE{"Cả 4 SC đều đạt?"}
    RE -->|"false: RC-903"| DENY
    RE -->|true| CH{"Action đã bị đổi ở SC2 / SC3?"}
    CH -->|true| SUB["SUBSTITUTE<br/>final_id := action thay thế"]
    CH -->|false| AL["ALLOW (RC-000)<br/>final_id := proposal_id"]

    DENY --> ENF["Enforcement<br/>thực thi final action"]
    SUB --> ENF
    AL --> ENF
    ENF --> LOG["Decision logger<br/>proposal_id, final_id, executed_id, decision,<br/>reason_codes, primary_reason,<br/>policy_version, overlap_protected"]
```

- Shield lỗi thì DENY (RC-903). Bản drawio dùng cùng mã này khi bước kiểm lại không đạt; SPEC §7.1 chỉ yêu cầu kiểm lại, không ghi mã cho nhánh đó.
- Ghi mọi reason code đã kích hoạt. `primary_reason` là code DENY đầu tiên, không có thì code SUBSTITUTE đầu tiên.
- Thay thế: ID 13-16 (/24) và 17-20 (600s) đều về ID 2, 5, 8, 11 của **cùng slot**. Shield không chọn mục tiêu mới.
- `unblock` slot không có rule: ALLOW, executed là no_op.
- Enforcement chỉ bỏ qua `rate_limit` lên slot đang block (`executed_id = 0`). Lệnh cùng loại thì enforcement thay rule và tính lại timeout; chặn lặp là việc của shield (RC-302) (SPEC §6, §7). *Đổi (#27).*
- Nhánh RC-402 khi không đọc được trạng thái rule ở SC3 là `[OPEN]` (SPEC §7).

## 6. Hiện trạng code trên nhánh `thảo` (2026-12-25, chỉ đọc)

| Phần | Trạng thái |
|---|---|
| `sim/` và script train | chưa có code |
| PPO | chưa có; `policies/policies.py` có `MockPPOPolicy` là luật viết tay |
| `shield/`, `logger/` | có code (nguồn `origin/minanh`), đang nằm trong working tree, chưa commit |
| Shield trong lab | `lab/runner.py --shield` đã nối (policy -> shield -> adapter -> gateway), mặc định chạy trong container `controller`; `--controller local` là cách cũ. Đã chạy thử trên lab, là pilot, không phải số RQ |
| `checker/` | `lab/runner.py` chụp ruleset sau reset và sau mỗi bước, chấm bằng `checker/episode_check.py`, lưu `snapshots_<tag>.jsonl.gz`; đã chạy thử 2 episode ngắn, chưa chấm episode nào của thí nghiệm chính (`docs/design-system.md` mục 3.5) |
| `config/experiment.yaml` | đã có số đo nền, không còn `null`; một số giá trị còn tạm (ngưỡng availability, ngưỡng latency) |
