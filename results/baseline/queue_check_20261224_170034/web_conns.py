# Chạy trong web: mỗi giây đếm kết nối ESTABLISHED tới cổng 80, tách riêng nguồn attacker1 (10.10.1.21).
import sys, time
for _ in range(int(sys.argv[1])):
    att = other = 0
    for line in open("/proc/net/tcp").read().splitlines()[1:]:
        f = line.split()
        if f[1].endswith(":0050") and f[3] == "01":
            if f[2].startswith("15010A0A"): att += 1
            else: other += 1
    print(att, other, flush=True)
    time.sleep(1)
