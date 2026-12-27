"""gateway/telemetry.py: đọc lỗi phải báo thiếu và giữ giá trị trước (SPEC §5). Không cần Docker."""

import io
import json
import threading

import pytest

from gateway import telemetry

FLOW = "tcp 6 100 ESTABLISHED src=10.10.1.21 dst=10.10.2.10 sport=5000 dport=80\n"


class Response(io.BytesIO):
    status = 200


class Gateway:
    def __init__(self, monkeypatch, telemetry_ready=False):
        self.now = 1000.0
        self.packets = 0
        self.post_packets = 0   # counter đặt sau rule drop (SPEC §9)
        self.cmds = []
        self.telemetry_ready = telemetry_ready  # chain telemetry đã có đủ counter từ lần chạy trước
        self.total_requests = 0
        self.nft_ok = self.conntrack_ok = self.metrics_ok = True
        self.read_takes_s = 0.0  # lệnh có timeout ngắn hơn mức này thì hỏng
        self.barrier = None
        monkeypatch.setattr(telemetry, "_run_cmd", self.run)
        monkeypatch.setattr(telemetry.urllib.request, "urlopen", self.urlopen)
        monkeypatch.setattr(telemetry.time, "time", lambda: self.now)
        self.collector = telemetry.TelemetryCollector()

    def run(self, cmd, timeout=3.0):
        self.cmds.append(list(cmd))
        if cmd[:6] == ["nft", "list", "chain", "inet", "saferl_defense", "telemetry"] and self.telemetry_ready:
            return 0, " ".join(f'counter name "{n}"' for n in telemetry.ALL_COUNTER_NAMES if not n.startswith("post_")), ""
        if cmd[:4] == ["nft", "-j", "list", "counters"]:
            if not self.nft_ok:
                return -1, "", "timeout"
            items = [{"counter": {"name": n, "packets": p, "bytes": p}}
                     for n in telemetry.ALL_COUNTER_NAMES
                     for p in [self.post_packets if n.startswith("post_") else self.packets]]
            return 0, json.dumps({"nftables": items}), ""
        if cmd[0] == "conntrack":
            if self.barrier:
                self.barrier.wait()
            if not self.conntrack_ok or timeout < self.read_takes_s:
                return -1, "", "timeout"
            return 0, FLOW, ""
        if cmd[:3] == ["nft", "list", "counters"]:
            return -1, "", "timeout"
        return 0, "", ""

    def urlopen(self, url, timeout):
        if self.barrier:
            self.barrier.wait()
        if timeout < self.read_takes_s or (url.endswith("/metrics") and not self.metrics_ok):
            raise OSError("timeout")
        return Response(json.dumps({"total_requests": self.total_requests, "rps_10s": 1.0}).encode())

    def collect(self, after_s=5.0, settle=True):
        """settle: chờ lần đọc web (health, /metrics) chạy nền xong, để lần collect sau thấy kết quả (giống 5s giữa hai bước)."""
        self.now += after_s
        out = self.collector.collect()
        if settle:
            self.collector.wait_pending_web_reads()
        return out


@pytest.fixture
def gateway(monkeypatch):
    return Gateway(monkeypatch)


def test_failed_counter_read_is_reported_and_keeps_previous_rates(gateway):
    gateway.packets = 100
    gateway.collect()
    gateway.packets = 200
    assert gateway.collect()["nft"]["total_pps"] == 20.0
    gateway.nft_ok = False
    missed = gateway.collect()["nft"]
    assert missed["ok"] is False
    assert missed["total_pps"] == 20.0
    assert missed["counters"]["total_cnt"]["packets"] == 200


def test_rate_after_a_missed_read_spans_the_whole_gap(gateway):
    gateway.packets = 100
    gateway.collect()
    gateway.nft_ok = False
    gateway.collect()
    gateway.nft_ok, gateway.packets = True, 300
    out = gateway.collect()
    assert out["nft"]["ok"] is True
    assert out["nft"]["total_pps"] == 20.0  # 200 gói trong 10s, không phải 300 gói trong 5s
    assert out["conntrack"]["per_ip"]["10.10.1.21"]["tot_pps"] == 20.0


def test_failed_conntrack_read_is_reported_and_keeps_previous_values(gateway):
    assert gateway.collect()["conntrack"]["total"] == 1
    gateway.conntrack_ok = False
    out = gateway.collect()["conntrack"]
    assert out["ok"] is False
    assert out["total"] == 1
    assert out["per_ip"]["10.10.1.21"]["http_conns"] == 1


def test_failed_metrics_read_keeps_previous_total(gateway):
    gateway.total_requests = 50
    gateway.collect()
    gateway.collect()                          # thấy kết quả lần đọc đầu (50); lần đọc thứ hai sẽ lỗi
    gateway.metrics_ok = False
    gateway.collect()
    out = gateway.collect()["web"]             # thấy kết quả lần đọc lỗi
    assert out["metrics_ok"] == 0
    assert out["total_requests"] == 50


def test_slow_reads_under_load_are_not_lost(gateway):
    gateway.read_takes_s = 3.0
    gateway.total_requests = 50
    gateway.collect()
    out = gateway.collect()
    assert out["conntrack"]["ok"] is True
    assert out["web"]["metrics_ok"] == 1 and out["web"]["health_ok"] == 1 and out["web"]["total_requests"] == 50


def test_web_reads_run_concurrently_with_conntrack_so_a_step_fits_dt(gateway, monkeypatch):
    started = threading.Event()
    real_run, real_urlopen = telemetry._run_cmd, telemetry.urllib.request.urlopen

    def run(cmd, timeout=3.0):
        if cmd[0] == "conntrack":
            assert started.wait(2), "đọc web chưa bắt đầu khi conntrack chạy: các nguồn đang đọc nối tiếp"
        return real_run(cmd, timeout)

    def urlopen(url, timeout):
        started.set()
        return real_urlopen(url, timeout)

    monkeypatch.setattr(telemetry, "_run_cmd", run)
    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    assert gateway.collect()["conntrack"]["ok"] is True
    assert gateway.collect()["web"]["metrics_ok"] == 1


# ---- health probe và /metrics của web đọc ở nền: web quá tải thì bước không phải chờ (H, #52) ----

def test_a_slow_health_probe_does_not_delay_the_step(gateway, monkeypatch):
    release = threading.Event()
    real = telemetry.urllib.request.urlopen

    def urlopen(url, timeout):
        if url.endswith("/health"):
            release.wait(5)
        return real(url, timeout)

    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    box = {}
    t = threading.Thread(target=lambda: box.update(out=gateway.collect(settle=False)))
    t.start()
    t.join(2)
    assert not t.is_alive(), "collect() chờ health probe"
    assert box["out"]["web"]["health_age_s"] is None           # chưa có lần probe nào xong
    release.set()
    gateway.collector.wait_pending_web_reads()


def test_health_shown_is_from_the_previous_read_and_the_lag_is_reported(gateway):
    first = gateway.collect()["web"]
    assert first["health_ok"] == 0 and first["health_age_s"] is None       # chưa có lần đọc nào xong: không báo web sống
    second = gateway.collect()["web"]
    assert (second["health_ok"], second["health_age_s"]) == (1, 5.0)
    assert second["health_latency_ms"] >= 0.0

def test_a_slow_metrics_read_does_not_delay_the_step(gateway, monkeypatch):
    release = threading.Event()
    real = telemetry.urllib.request.urlopen

    def urlopen(url, timeout):
        if url.endswith("/metrics"):
            release.wait(5)
        return real(url, timeout)

    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    box = {}
    t = threading.Thread(target=lambda: box.update(out=gateway.collect(settle=False)))
    t.start()
    t.join(2)
    assert not t.is_alive(), "collect() chờ /metrics"
    assert box["out"]["web"]["metrics_ok"] == 0               # chưa có lần đọc nào xong
    release.set()
    gateway.collector.wait_pending_web_reads()


def test_metrics_shown_are_from_the_previous_read_and_the_lag_is_reported(gateway):
    gateway.total_requests = 50
    first = gateway.collect()["web"]
    assert first["metrics_ok"] == 0 and first["metrics_age_s"] is None
    gateway.total_requests = 80
    second = gateway.collect()["web"]
    assert (second["metrics_ok"], second["total_requests"], second["metrics_age_s"]) == (1, 50, 5.0)
    third = gateway.collect()["web"]
    assert (third["total_requests"], third["requests_delta"]) == (80, 30)


def test_no_second_metrics_read_starts_while_one_is_still_running(gateway, monkeypatch):
    release, calls = threading.Event(), []
    real = telemetry.urllib.request.urlopen

    def urlopen(url, timeout):
        if url.endswith("/metrics"):
            calls.append(1)
            release.wait(5)
        return real(url, timeout)

    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    for _ in range(3):
        gateway.collect(settle=False)
    assert len(calls) == 1
    release.set()
    gateway.collector.wait_pending_web_reads()
    gateway.collect()
    assert len(calls) == 2


def test_health_probe_finishes_before_the_metrics_read_starts(gateway, monkeypatch):
    # Hai lần đọc web cùng chạy ở nền nhưng nối tiếp: /metrics không làm nhiễu độ trễ của health probe
    events = []
    real_urlopen = telemetry.urllib.request.urlopen

    def urlopen(url, timeout):
        if url.endswith("/health"):
            threading.Event().wait(0.05)  # probe mất 50ms
            events.append("health xong")
        else:
            events.append("metrics bắt đầu")
        return real_urlopen(url, timeout)

    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    gateway.collect()
    assert events == ["health xong", "metrics bắt đầu"]


# ---- counter SAU rule drop, chỉ để đo mitigation (SPEC §9); observation vẫn dùng counter TRƯỚC drop (§5) ----

POST_CHAIN = ["nft", "add", "chain", "inet", "saferl_defense", "post_drop",
              "{ type filter hook forward priority 10; policy accept; }"]


def post_rules(gateway):
    return [c for c in gateway.cmds if c[:6] == ["nft", "add", "rule", "inet", "saferl_defense", "post_drop"]]


def test_post_drop_chain_runs_after_the_forward_chain_where_rules_drop(gateway):
    assert POST_CHAIN in gateway.cmds


def test_every_tracked_ip_has_post_drop_counters_for_all_four_kinds(gateway):
    counted = {c[c.index("name") + 1] for c in post_rules(gateway)}
    assert counted == {f"post_ip_{ip.split('.')[-1]}_{k}" for ip in telemetry.TRACKED_CLIENT_IPS
                       for k in ("tot", "syn", "http", "scan")}


def test_post_drop_rules_match_the_same_traffic_as_the_pre_drop_ones(gateway):
    pre = [c for c in gateway.cmds if c[:6] == ["nft", "add", "rule", "inet", "saferl_defense", "telemetry"]]
    strip = lambda c: [w.replace("post_", "") for w in c[6:]]
    assert [strip(c) for c in post_rules(gateway) if "ip_21_" in " ".join(c).replace("post_ip_21_", "ip_21_")] == \
           [strip(c) for c in pre if any(w.startswith("ip_21_") for w in c)]


def test_existing_telemetry_chain_is_not_flushed_but_post_drop_rules_are_still_added(monkeypatch):
    g = Gateway(monkeypatch, telemetry_ready=True)
    assert ["nft", "flush", "chain", "inet", "saferl_defense", "telemetry"] not in g.cmds
    assert post_rules(g)


def test_post_drop_counters_are_reported_apart_from_the_observation_counters(gateway):
    gateway.packets, gateway.post_packets = 1000, 100
    gateway.collect()
    gateway.packets, gateway.post_packets = 2000, 600
    out = gateway.collect()
    assert out["nft"]["total_pps"] == 200.0                          # trước drop, không đổi
    assert out["conntrack"]["per_ip"]["10.10.1.21"]["tot_pps"] == 200.0
    post = out["post_drop"]
    assert post["per_ip"]["10.10.1.21"]["tot_pps"] == 100.0           # 500 gói / 5s
    assert post["deltas"]["10.10.1.21"]["tot"] == 500


def test_post_drop_rate_is_zero_on_the_first_read_and_after_a_counter_reset(gateway):
    gateway.post_packets = 900
    assert gateway.collect()["post_drop"]["per_ip"]["10.10.1.21"]["tot_pps"] == 0.0
    gateway.post_packets = 0   # nft reset counters giữa hai episode
    assert gateway.collect()["post_drop"]["per_ip"]["10.10.1.21"]["tot_pps"] == 0.0


def test_unreadable_counters_keep_the_previous_post_drop_values(gateway):
    gateway.post_packets = 0
    gateway.collect()
    gateway.post_packets = 100
    gateway.collect()
    gateway.nft_ok = False
    out = gateway.collect()
    assert out["nft"]["ok"] is False
    assert out["post_drop"]["per_ip"]["10.10.1.21"]["tot_pps"] == 20.0
