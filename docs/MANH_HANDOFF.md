Mạnh handoff: Observation Contract & Gymnasium Simulator

contract/observation.py: vector float32 cố định 18 chiều.
sim/env.py: khung (scaffold) Gymnasium với Discrete(22) và Box(18,).
Unit test cho shape, dtype, giới hạn giá trị (bounds), validation, reset và step của vector.
Thứ tự observation

[S0 x4, S1 x4, S2 x4, S3 x4, web x2]

Mỗi slot:

pkt_rate: min(1, log1p(x) / log1p(PPS_MAX)), mặc định PPS_MAX=10000.
new_conn_rate: min(1, log1p(x) / log1p(CONN_MAX)), mặc định CONN_MAX=5000.
threshold_events: events / K, mặc định K=6.
restrict_state: 0, 0.5 hoặc 1.

Web:

http_success_rate nằm trong [0,1].
latency_p95: min(1, p95_ms / 2000).


Trạng thái quan trọng

Simulator hiện là khung để tích hợp (integration scaffold), chưa phải kết quả simulation đã hiệu chỉnh:

traffic khởi đầu từ các giá trị benign giả lập (synthetic);
tác động của các restriction là placeholder giả lập;
reward mặc định là 0.0 cho đến khi nhóm chốt (freeze) cách tính reward chính xác;
dt_seconds=5 và max_steps=200 là giá trị mặc định tạm thời theo SPEC v3.2, có thể cấu hình.

Trước khi train PPO, phải dùng số đo lab baseline của TV1 để hiệu chỉnh các hằng số dùng chung. Không báo cáo output của scaffold như kết quả thực nghiệm.