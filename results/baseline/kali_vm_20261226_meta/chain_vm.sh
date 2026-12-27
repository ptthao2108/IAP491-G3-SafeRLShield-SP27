#!/bin/bash
# Chuỗi đo qua đêm trên VM: chờ sweep chính xong rồi chạy lần lượt probe, ttl-test, đo nền mục B.
cd ~/saferl
LOG=~/chain_vm.log
stamp() { echo "$(date +%F\ %T) $*" | tee -a "$LOG"; }
SWEEP_PID=$(pgrep -f "scripts.threshold_sweep --reps 3" | head -1)
stamp "CHỜ sweep chính pid=${SWEEP_PID:-không-thấy}"
while [ -n "$SWEEP_PID" ] && kill -0 "$SWEEP_PID" 2>/dev/null; do sleep 30; done
stamp "SWEEP_CHINH_XONG"
stamp "START probe";    python -m scripts.threshold_sweep --probe --reps 3    > ~/sweep_vm_probe.log 2>&1; stamp "EXIT probe $?"
stamp "START ttl-test"; python -m scripts.threshold_sweep --ttl-test --reps 3 > ~/sweep_vm_ttl.log 2>&1;   stamp "EXIT ttl-test $?"
D=results/baseline/muc_B_vm_$(date +%Y%m%d_%H%M%S); mkdir -p "$D"; cp ~/run_B_vm.py "$D/run_B.py"
stamp "START muc_B dir=$D"; python "$D/run_B.py" > ~/muc_B_vm.log 2>&1; stamp "EXIT muc_B $?"
stamp "CHAIN_XONG"
