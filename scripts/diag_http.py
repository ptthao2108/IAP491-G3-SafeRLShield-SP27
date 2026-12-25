"""Chẩn đoán HTTP flood: chạy đúng run_http_flood của traffic/attack_runner.py và in mỗi giây.

Chạy bên trong attacker (mã được đưa vào qua stdin):
    docker exec -i saferl_attacker1 python3 - 100 40 [dung_san] < scripts/diag_http.py

dung_san: dựng urllib opener một lần trước khi tạo luồng (để tách chi phí khởi động).
"""

import sys
import threading
import time
import urllib.request

sys.path.insert(0, "/app")
import attack_runner  # noqa: E402  (mount từ traffic/attack_runner.py)


def cpu_stat():
    with open("/sys/fs/cgroup/cpu.stat") as f:
        return {k: int(v) for k, v in (line.split() for line in f)}


def main():
    concurrency, duration = int(sys.argv[1]), int(sys.argv[2])
    if "dung_san" in sys.argv[3:]:
        urllib.request.install_opener(urllib.request.build_opener())
    real_urlopen = urllib.request.urlopen
    done = []  # thời gian mỗi request xong (giây)

    def counted(*args, **kwargs):
        t0 = time.time()
        resp = real_urlopen(*args, **kwargs)
        done.append(time.time() - t0)
        return resp

    urllib.request.urlopen = counted
    worker = threading.Thread(target=attack_runner.run_http_flood, args=("10.10.2.10", 80, duration, concurrency))
    base_threads = threading.active_count()
    start, prev_cpu, prev_n, prev_t = time.time(), cpu_stat(), 0, time.time()
    worker.start()
    while worker.is_alive():
        time.sleep(1.0)
        now, cpu, n = time.time(), cpu_stat(), len(done)
        window = done[prev_n:n]
        dt = now - prev_t
        print(f"t={now - start:5.1f}s req/s={len(window) / dt:6.1f} "
              f"avg_ms={1000 * sum(window) / len(window) if window else 0:7.0f} "
              f"threads={threading.active_count() - base_threads - 1:3d} "
              f"cpu={(cpu['usage_usec'] - prev_cpu['usage_usec']) / dt / 1e4:5.1f}% "
              f"bi_bop={(cpu['throttled_usec'] - prev_cpu['throttled_usec']) / dt / 1e3:6.0f}ms/s", flush=True)
        prev_cpu, prev_n, prev_t = cpu, n, now


main()
