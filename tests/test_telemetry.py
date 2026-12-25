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

    def collect(self, after_s=5.0):
        self.now += after_s
        return self.collector.collect()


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
    gateway.metrics_ok = False
    out = gateway.collect()["web"]
    assert out["metrics_ok"] == 0
    assert out["total_requests"] == 50


def test_slow_reads_under_load_are_not_lost(gateway):
    gateway.read_takes_s = 3.0
    gateway.total_requests = 50
    out = gateway.collect()
    assert out["conntrack"]["ok"] is True
    assert out["web"]["metrics_ok"] == 1 and out["web"]["health_ok"] == 1


def test_slow_sources_are_read_concurrently_so_a_step_fits_dt(gateway):
    gateway.barrier = threading.Barrier(3, timeout=2)  # đọc nối tiếp thì barrier vỡ
    out = gateway.collect()
    assert out["conntrack"]["ok"] is True
    assert out["web"]["metrics_ok"] == 1 and out["web"]["health_ok"] == 1


def test_health_probe_is_not_disturbed_by_other_reads(gateway, monkeypatch):
    # Đo trên lab: đọc song song ngay từ đầu làm health_latency tăng (p90 6ms -> 19ms) khi web rảnh
    events = []
    real_run, real_urlopen = telemetry._run_cmd, telemetry.urllib.request.urlopen

    def run(cmd, timeout=3.0):
        if cmd[0] == "conntrack":
            events.append("conntrack bắt đầu")
        return real_run(cmd, timeout)

    def urlopen(url, timeout):
        if url.endswith("/health"):
            threading.Event().wait(0.05)  # probe mất 50ms
            events.append("health xong")
        else:
            events.append("metrics bắt đầu")
        return real_urlopen(url, timeout)

    monkeypatch.setattr(telemetry, "_run_cmd", run)
    monkeypatch.setattr(telemetry.urllib.request, "urlopen", urlopen)
    gateway.collect()
    assert events[0] == "health xong"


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
