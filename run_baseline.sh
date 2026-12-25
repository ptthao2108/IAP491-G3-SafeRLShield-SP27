#!/bin/bash
set -e

mkdir -p ./results/lab_runs/locust/baseline

echo "=== 0. Dọn sạch luật phòng thủ trên Gateway ==="
docker exec saferl_gateway nft flush chain inet saferl_defense forward 2>/dev/null || true

run_case() {
  NAME=$1
  ATTACK_CMD=$2
  echo ""
  echo ">>> Đang chạy kịch bản: $NAME (30s)..."

  # Bắt đầu Locust trên benign1 ở chế độ nền
  docker exec saferl_benign1 locust \
    -f /app/locust/locustfile.py \
    --headless \
    --host http://10.10.2.10 \
    -u 5 -r 1 -t 30s \
    --csv="/app/locust/baseline/${NAME}" \
    --only-summary > /dev/null 2>&1 &
  LOCUST_PID=$!

  # Nếu có tấn công: chờ 5s rồi bắn trong 20s (giây 5 -> 25)
  if [ -n "$ATTACK_CMD" ]; then
    sleep 5
    echo "    [Attacker] Bắt đầu tấn công..."
    eval "$ATTACK_CMD" > /dev/null 2>&1 &
    ATTACK_PID=$!
    wait $ATTACK_PID
  fi

  wait $LOCUST_PID
  echo "    Hoàn tất $NAME. Nghỉ 5s để web_server hồi phục..."
  sleep 5
}

# 1. Benign Only
run_case "01_benign_only" ""

# 2. Benign + HTTP Flood (25 luồng)
run_case "02_http_flood" "docker exec saferl_attacker1 python3 /app/attack_runner.py --type http_flood --duration 20 --concurrency 25"

# 3. Benign + SYN Flood (50 pkt/s)
run_case "03_syn_flood" "docker exec saferl_attacker1 python3 /app/attack_runner.py --type syn_flood --duration 20 --rate 50"

# 4. Benign + Port Scan (cổng 1-1000)
run_case "04_port_scan" "docker exec saferl_attacker1 python3 /app/attack_runner.py --type port_scan --duration 20 --ports 1-1000"

echo ""
echo "=== HOÀN TẤT TOÀN BỘ BASELINE TEST ==="
