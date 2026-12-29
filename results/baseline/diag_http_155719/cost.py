import time, sys, urllib.request
def t(fn, n=5):
    w=time.perf_counter(); c=time.process_time()
    for _ in range(n): fn()
    return (time.process_time()-c)/n*1000, (time.perf_counter()-w)/n*1000
print("python", sys.version.split()[0])
print("vong lap co dinh 3e6 (cpu_ms, wall_ms): %.0f %.0f" % t(lambda: sum(i*i for i in range(3_000_000)), 2))
print("build_opener() (cpu_ms, wall_ms): %.1f %.1f" % t(urllib.request.build_opener, 10))
urllib.request.install_opener(urllib.request.build_opener())
print("1 request /search khi da co opener (cpu_ms, wall_ms): %.2f %.2f" % t(lambda: urllib.request.urlopen("http://10.10.2.10/search?q=network", timeout=5).read(), 100))
