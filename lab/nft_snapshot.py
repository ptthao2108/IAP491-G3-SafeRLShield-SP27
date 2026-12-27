"""Chụp ruleset nftables từ gateway (SPEC §9.1). Checker không chạy lệnh; nó chỉ đọc ảnh do module này lưu."""

import json
import subprocess
import time


def snapshot(container="saferl_gateway", run=subprocess.run):
    """Trả {"t": thời điểm, "nft": JSON thô của `nft -j list ruleset`} để lưu và chấm lại offline."""
    t = time.time()
    proc = run(["docker", "exec", container, "nft", "-j", "list", "ruleset"], capture_output=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"không đọc được ruleset: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return {"t": t, "nft": json.loads(proc.stdout.decode("utf-8"))}
