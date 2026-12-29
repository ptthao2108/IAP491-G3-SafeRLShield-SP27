# Pipeline SafeRL-Shield

Theo `docs/SPEC.md` §3 và §4.0. SPEC gắn nhãn `[PROPOSAL]` cho cả hai mục.

## 1. Pipeline lúc thực thi (§3)

```mermaid
flowchart TD
    T["traffic"] --> TE["telemetry"]
    TE --> O["observation"]
    O --> P["policy"]
    P -- "proposal" --> S["shield (chế độ on/off)"]
    S -- "final action" --> E["enforcement (nftables)"]
    S --> L["decision log"]
    E -- "executed action" --> N["nftables state"]
    N --> C["independent checker"]
    C --> SM["safety metrics"]
    L --> M["metrics"]
    C -- "checker report" --> M
    H["traffic / health"] --> M
```

- Agent không gọi thẳng firewall. Mọi action đi qua một đường duy nhất.
- `proposal` là action policy đề xuất, `final` là sau shield, `executed` là đã áp trên gateway.
- Phản ứng ở mức giây, không can thiệp từng gói tin.
- PPO train không có shield. Action đã sửa không đưa ngược lại làm tín hiệu train.

## 2. Giai đoạn thực hiện (§4.0)

```mermaid
flowchart TD
    B1["1. Đo nền (lab)<br/>Δt, reset, pps, ngưỡng, gate cường độ"]
    B2["2. Phát triển, train (sim)<br/>hiệu chỉnh sim, train PPO không shield,<br/>đo unsafe proposal"]
    B3["3. Pilot (lab)<br/>reward, ngưỡng static, SC3,<br/>ngưỡng availability, gate pilot"]
    B4["4. Freeze<br/>train lần cuối 3 train_seed, git tag"]
    B5["5. Test chính thức (lab)<br/>số liệu RQ1-RQ3"]
    B6["6. Bổ sung, tùy chọn, hoãn (sim)<br/>held-out, ablation mức 2"]
    B1 --> B2 --> B3 --> B4 --> B5
    B5 -.-> B6
```
