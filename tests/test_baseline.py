"""Phần tính toán thuần của scripts/baseline.py (không cần Docker)."""

import importlib.util
import pathlib
import sys
import types

from scripts import baseline
from scripts.baseline import (ATTACKS, attack_args, count_established, count_good, linux_power_state, lost_share, request_rates, locust_summary, throttle, percentile, power_state, power_valid, rates, run_plan,
                              slow_ratio, summarize_probes, window_requests)


def test_rates_per_second():
    prev = {"ip_21_tot": 100, "ip_21_syn": 10}
    cur = {"ip_21_tot": 350, "ip_21_syn": 60}
    assert rates(prev, cur, 5.0) == {"ip_21_tot": 50.0, "ip_21_syn": 10.0}


def test_rates_counter_reset_is_missing_not_spike():
    # Counter nhỏ hơn mẫu trước (bị reset) hoặc không có mẫu trước: bỏ mẫu, không ghi số giả
    assert rates({"a": 100}, {"a": 5, "b": 7}, 5.0) == {"a": None, "b": None}


def test_summarize_probes():
    probes = [{"ok": True, "ms": 10.0}] * 19 + [{"ok": False, "ms": 1000.0}]
    out = summarize_probes(probes)
    assert out["n"] == 20
    assert out["availability"] == 0.95
    assert out["latency_p95_ms"] == 10.0


def test_summarize_probes_empty_is_unknown():
    assert summarize_probes([]) == {"n": 0, "availability": None, "latency_p50_ms": None, "latency_p95_ms": None}


def test_percentile_nearest_rank():
    assert percentile([1, 2, 3, 4], 50) == 2
    assert percentile([1, 2, 3, 4], 95) == 4


def test_locust_summary_reads_aggregated_row():
    text = ("Type,Name,Request Count,Failure Count,Median Response Time,95%\n"
            "GET,GET /,10,0,11,20\n"
            ",Aggregated,289,2,23,36\n")
    assert locust_summary(text) == {"requests": 289, "failures": 2, "median_ms": 23.0, "p95_ms": 36.0}


def test_locust_summary_without_aggregated_row_is_unknown():
    assert locust_summary("Type,Name,Request Count\n") is None


def test_slow_ratio_counts_failures_as_slow():
    probes = [{"ok": True, "ms": 10.0}, {"ok": True, "ms": 150.0}, {"ok": False, "ms": 5.0}, {"ok": True, "ms": 90.0}]
    assert slow_ratio(probes, 100) == 0.5
    assert slow_ratio([], 100) is None


def test_power_state_from_windows_power_line_status():
    assert power_state("Online\r\n") == "sac"
    assert power_state("Offline\r\n") == "pin"
    assert power_state("") == "khong_ro"  # máy không phải Windows hoặc lệnh lỗi: không đoán


def _fake_sysfs(tmp_path, **supplies):
    """supplies: tên -> (type, online hoặc None). Dựng thư mục giống /sys/class/power_supply."""
    for name, (kind, online) in supplies.items():
        d = tmp_path / name
        d.mkdir()
        (d / "type").write_text(kind + "\n")
        if online is not None:
            (d / "online").write_text(online + "\n")
    return str(tmp_path)


def test_linux_power_state_ac_online_is_charging(tmp_path):
    root = _fake_sysfs(tmp_path, AC=("Mains", "1"), BAT0=("Battery", None))
    assert linux_power_state(root) == "sac"


def test_linux_power_state_ac_offline_is_battery(tmp_path):
    root = _fake_sysfs(tmp_path, AC=("Mains", "0"), BAT0=("Battery", None))
    assert linux_power_state(root) == "pin"


def test_linux_power_state_unknown_when_no_mains_or_no_dir(tmp_path):
    assert linux_power_state(_fake_sysfs(tmp_path, BAT0=("Battery", None))) == "khong_ro"  # chỉ có pin: không đoán
    assert linux_power_state(str(tmp_path / "khong_co")) == "khong_ro"


def test_linux_power_state_unreadable_online_is_unknown(tmp_path):
    root = _fake_sysfs(tmp_path, AC=("Mains", "x"))
    assert linux_power_state(root) == "khong_ro"


def test_read_power_uses_sysfs_on_linux_and_never_calls_powershell(monkeypatch):
    monkeypatch.setattr(baseline.platform, "system", lambda: "Linux")
    monkeypatch.setattr(baseline, "linux_power_state", lambda: "sac")
    monkeypatch.setattr(baseline, "sh", lambda *a, **k: (_ for _ in ()).throw(AssertionError("không được gọi powershell trên Linux")))
    assert baseline.read_power() == "sac"


def test_phase_is_invalid_when_on_battery_or_power_changes():
    assert power_valid("sac", "sac")
    assert power_valid("khong_ro", "khong_ro")
    assert not power_valid("pin", "pin")
    assert not power_valid("sac", "pin")
    assert not power_valid("pin", "sac")


def test_locust_requests_only_counted_inside_window():
    text = "99.0,900,1\n100.0,10,1\n130.0,20,1\n159.9,30,0\n160.0,900,1\n"
    assert window_requests(text, 100.0, 60) == {"requests": 3, "failures": 1, "median_ms": 20.0, "p95_ms": 30.0}
    assert window_requests("", 100.0, 60) is None


def test_run_plan_interleaves_levels_across_repeats():
    assert run_plan(["http_flood", "benign"], [25, 100], 2) == [
        ("http_flood", 25, 1), ("http_flood", 100, 1), ("benign", None, 1),
        ("http_flood", 25, 2), ("http_flood", 100, 2), ("benign", None, 2),
    ]


def test_throttle_from_two_cpu_stat_readings():
    before = "usage_usec 1000000\nnr_periods 10\nnr_throttled 2\n"
    after = "usage_usec 6000000\nnr_periods 210\nnr_throttled 202\n"
    assert throttle(before, after, 20.0) == {"cpus_used": 0.25, "periods": 200, "throttled": 200}


def test_count_established_connections_from_one_source():
    text = ("  sl  local_address rem_address   st\n"
            "   0: 00000000:0050 00000000:0000 0A\n"       # đang nghe
            "   1: 0A020A0A:0050 15010A0A:C350 01\n"       # attacker 10.10.1.21
            "   2: 0A020A0A:0050 0B010A0A:C351 01\n"       # benign 10.10.1.11
            "   3: 0A020A0A:0050 15010A0A:C352 06\n")      # TIME_WAIT
    assert count_established(text, "10.10.1.21") == 1


def test_good_benign_requests_are_ok_and_within_4s():
    text = "99.0,10,1\n100.0,10,1\n110.0,4000,1\n120.0,4001,1\n130.0,10,0\n160.0,10,1\n"
    assert count_good(text, 100.0, 60) == 2


def test_lost_share_against_benign_only_keeps_negative_values():
    assert lost_share(197, [239, 239]) == 0.1757
    assert lost_share(250, [235]) == -0.0638   # nhiễu: giữ nguyên, không cắt về 0
    assert lost_share(10, []) is None          # không có benign-only thì không tính


def test_web_rate_skips_samples_where_metrics_could_not_be_read():
    samples = [{"web_total_requests": v, "dt_s": 5.0} for v in (None, 100, 600, None, 900)]
    assert request_rates(samples) == [100.0]


def test_benign_requests_carry_a_4s_timeout(monkeypatch):
    # Không có timeout thì request bị chặn treo mãi và không được ghi lại
    fake = types.ModuleType("locust")
    fake.HttpUser, fake.task, fake.between = object, lambda w: lambda f: f, lambda a, b: None
    fake.events = types.SimpleNamespace(request=types.SimpleNamespace(add_listener=lambda f: f))
    monkeypatch.setitem(sys.modules, "locust", fake)
    path = pathlib.Path(__file__).resolve().parents[1] / "traffic" / "locustfile.py"
    spec = importlib.util.spec_from_file_location("lab_locustfile", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls = []
    user = module.BenignUser()
    user.client = types.SimpleNamespace(get=lambda *a, **k: calls.append(k), post=lambda *a, **k: calls.append(k))
    for name in ("home", "items", "search", "login"):
        getattr(user, name)()
    assert [k.get("timeout") for k in calls] == [4, 4, 4, 4]


def test_probe_slower_than_4s_is_not_available():
    out = summarize_probes([{"ok": True, "ms": 3999.0}, {"ok": True, "ms": 4500.0}])
    assert out["availability"] == 0.5
    assert out["latency_p95_ms"] == 4500.0   # độ trễ vẫn tính trên mọi response 200
