# Chạy trong prober: latency của một request thường tới /search, mỗi giây một lần.
import sys, time, urllib.request
for _ in range(int(sys.argv[1])):
    t = time.time()
    urllib.request.urlopen("http://10.10.2.10/search?q=router", timeout=5).read()
    print(round((time.time() - t) * 1000, 1), flush=True)
    time.sleep(1)
