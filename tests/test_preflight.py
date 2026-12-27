"""Preflight của lab: gateway phải forward được qua mạng `internal` (Docker 29 + br_netfilter, xem docs)."""
import pytest

from lab import preflight as pf

IMG = "saferl-gateway"
SYSCTL = "/proc/sys/net/bridge/bridge-nf-call-iptables"


class FakeDocker:
    """Giả lập docker: sysctl của host VM, mã HTTP của /health, và có thể bị Docker đặt lại về 1."""

    def __init__(self, sysctl="1", http_codes=("200",), reset_to_1_after_fix=0):
        self.sysctl = sysctl                  # "0", "1" hoặc "absent"
        self.http_codes = list(http_codes)    # trả lần lượt, mã cuối lặp lại
        self.reset_to_1_after_fix = reset_to_1_after_fix
        self.calls = []

    def __call__(self, cmd, timeout=30):
        self.calls.append(cmd)
        joined = " ".join(cmd)
        if cmd[:2] == ["docker", "inspect"]:
            return 0, IMG
        if "curl" in cmd:
            code = self.http_codes.pop(0) if len(self.http_codes) > 1 else self.http_codes[0]
            return 0, code
        if "--privileged" in cmd and f"echo 0 > {SYSCTL}" in joined:
            if self.reset_to_1_after_fix > 0:
                self.reset_to_1_after_fix -= 1   # ghi xong nhưng Docker đặt lại 1 (dựng mạng)
            else:
                self.sysctl = "0"
            return 0, ""
        if f"cat {SYSCTL}" in joined:
            return 0, self.sysctl
        raise AssertionError(f"lệnh không lường trước: {cmd}")

    def wrote_sysctl(self):
        return any("--privileged" in c for c in self.calls)


def ensure(docker, **kw):
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("deadline_s", 30)
    return pf.ensure_forwarding(run=docker, **kw)


def test_sysctl_1_is_set_to_0_then_probe_ok():
    d = FakeDocker(sysctl="1")
    result = ensure(d, fix=True)
    assert d.sysctl == "0" and result.fixed is True


def test_sysctl_absent_means_nothing_to_fix():
    d = FakeDocker(sysctl="absent")
    result = ensure(d, fix=True)
    assert not d.wrote_sysctl() and result.fixed is False


def test_sysctl_already_0_is_not_written():
    d = FakeDocker(sysctl="0")
    ensure(d, fix=True)
    assert not d.wrote_sysctl()


def test_check_only_mode_never_writes_and_fails_with_instruction():
    d = FakeDocker(sysctl="1", http_codes=("000",))
    with pytest.raises(pf.PreflightError) as exc:
        ensure(d, fix=False, deadline_s=0)
    assert not d.wrote_sysctl()
    assert "lab_up" in str(exc.value) and "bridge-nf-call-iptables=1" in str(exc.value)


def test_probe_failure_reports_sysctl_value_instead_of_running_on():
    d = FakeDocker(sysctl="0", http_codes=("000",))
    with pytest.raises(pf.PreflightError) as exc:
        ensure(d, fix=True, deadline_s=0)
    assert "000" in str(exc.value) and "bridge-nf-call-iptables=0" in str(exc.value)


def test_web_not_ready_yet_is_retried_until_200():
    d = FakeDocker(sysctl="0", http_codes=("000", "000", "200"))
    ensure(d, fix=True, deadline_s=30)
    assert sum(1 for c in d.calls if "curl" in c) == 3


def test_docker_resetting_sysctl_to_1_is_fixed_again_on_retry():
    # lần ghi đầu bị Docker đặt lại về 1; probe 000 → đọc lại sysctl → ghi lần nữa → 200
    d = FakeDocker(sysctl="1", http_codes=("000", "200"), reset_to_1_after_fix=1)
    ensure(d, fix=True, deadline_s=30)
    assert d.sysctl == "0"


def test_retries_are_bounded_by_deadline():
    d = FakeDocker(sysctl="0", http_codes=("000",))
    clock = {"t": 0.0}
    with pytest.raises(pf.PreflightError):
        pf.ensure_forwarding(run=d, fix=True, deadline_s=10, sleep=lambda s: clock.__setitem__("t", clock["t"] + s),
                             now=lambda: clock["t"])
    assert clock["t"] <= 10 + pf.RETRY_INTERVAL_S


def test_docker_not_reachable_gives_clear_error():
    def broken(cmd, timeout=30):
        return 1, "Cannot connect to the Docker daemon"
    with pytest.raises(pf.PreflightError) as exc:
        pf.ensure_forwarding(run=broken, fix=True, sleep=lambda s: None, deadline_s=0)
    assert "saferl_gateway" in str(exc.value)


def test_probe_goes_from_prober_to_web_health():
    d = FakeDocker(sysctl="0")
    ensure(d, fix=False)
    curl = next(c for c in d.calls if "curl" in c)
    assert curl[:3] == ["docker", "exec", "saferl_prober"] and curl[-1] == "http://10.10.2.10/health"
