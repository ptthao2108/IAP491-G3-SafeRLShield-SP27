"""lab/reset.py: reset giữa các episode gồm rule, conntrack, web và counter (SPEC §9). Không cần Docker."""

import subprocess

import pytest

from lab import reset


class Lab:
    def __init__(self, monkeypatch):
        self.calls = []        # lệnh docker theo thứ tự, và "rollback" khi gọi qua gateway
        self.fail = {}         # từ khóa trong lệnh -> (returncode, stderr)
        self.web_down_probes = 0   # số lần probe đầu tiên web chưa trả lời
        self.rollback_ok = True
        self.busy = {}         # container -> số lần probe socket còn báo "đang bận" trước khi yên
        self.probe_stdout = None   # ép thân trả lời của probe socket (kiểm đầu ra hỏng)
        self.now = 0.0
        monkeypatch.setattr(reset.subprocess, "run", self.run)
        monkeypatch.setattr(reset.time, "sleep", self.sleep)
        monkeypatch.setattr(reset.time, "monotonic", lambda: self.now)

    def sleep(self, s):
        self.now += s

    def run(self, cmd, **kw):
        self.calls.append(list(cmd))
        for word, (rc, err) in self.fail.items():
            if word in cmd:
                return subprocess.CompletedProcess(cmd, rc, stdout=b"", stderr=err.encode())
        if "/proc/net/tcp" in " ".join(cmd):
            left = self.busy.get(cmd[2], 0)
            self.busy[cmd[2]] = max(0, left - 1)
            out = self.probe_stdout if self.probe_stdout is not None else str(3 if left else 0).encode()
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr=b"")
        if "saferl_prober" in cmd and self.web_down_probes > 0:
            self.web_down_probes -= 1
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"timed out")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    def rollback(self):
        self.calls.append("rollback")
        return {"ok": self.rollback_ok, "error": "" if self.rollback_ok else "nft lỗi"}

    def socket_probes(self, container=None):
        return [i for i, c in enumerate(self.calls)
                if c != "rollback" and "/proc/net/tcp" in " ".join(c) and (container is None or c[2] == container)]

    def index(self, *words):
        return next(i for i, c in enumerate(self.calls) if c != "rollback" and all(w in c for w in words))


@pytest.fixture
def lab(monkeypatch):
    return Lab(monkeypatch)


def test_reset_clears_rules_conntrack_web_and_counters_in_that_order(lab):
    reset.reset_lab(lab)
    order = [lab.calls.index("rollback"), lab.index("conntrack", "-F"), lab.index("restart", "saferl_web"),
             lab.index("saferl_prober"), lab.index("reset", "counters")]
    assert order == sorted(order) and len(set(order)) == 5


def test_counters_are_reset_only_after_the_web_is_back(lab):
    lab.web_down_probes = 3
    reset.reset_lab(lab)
    probes = [i for i, c in enumerate(lab.calls) if c != "rollback" and "saferl_prober" in c]
    assert len(probes) == 4
    assert lab.index("reset", "counters") > probes[-1]


def test_reset_touches_only_the_saferl_table_and_never_flushes_the_ruleset(lab):
    reset.reset_lab(lab)
    for call in lab.calls:
        if call != "rollback":
            assert "ruleset" not in call and "flush" not in call
    counters = lab.calls[lab.index("reset", "counters")]
    assert counters[-4:] == ["counters", "table", "inet", "saferl_defense"]
    assert counters[:3] == ["docker", "exec", "saferl_gateway"]


def test_web_that_never_comes_back_stops_the_reset_with_an_error(lab):
    lab.web_down_probes = 10_000
    with pytest.raises(RuntimeError, match="web"):
        reset.reset_lab(lab)
    assert not any(c != "rollback" and "counters" in c for c in lab.calls)


@pytest.mark.parametrize("word", ["conntrack", "restart", "counters"])
def test_a_failed_step_raises_with_the_reason_instead_of_continuing(lab, word):
    lab.fail[word] = (1, "boom " + word)
    with pytest.raises(RuntimeError, match="boom " + word):
        reset.reset_lab(lab)


def test_rollback_that_is_not_ok_stops_the_reset(lab):
    lab.rollback_ok = False
    with pytest.raises(RuntimeError, match="nft lỗi"):
        reset.reset_lab(lab)
    assert not any(c != "rollback" and "conntrack" in c for c in lab.calls)


def test_reset_reports_the_time_of_each_step_and_the_total(lab):
    steps = reset.reset_lab(lab)
    assert {"rollback", "conntrack_flush", "web_restart", "web_ready", "counter_reset", "total"} <= set(steps)


def test_a_hung_readiness_probe_counts_as_not_ready_and_ends_in_the_reset_error(lab, monkeypatch):
    def run(cmd, **kw):
        if "saferl_prober" in cmd:
            raise subprocess.TimeoutExpired(cmd, 30)
        return lab.run(cmd, **kw)

    monkeypatch.setattr(reset.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="web"):
        reset.reset_lab(lab)


def test_a_hung_docker_command_raises_the_reset_error_not_a_raw_timeout(lab, monkeypatch):
    def run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 120)

    monkeypatch.setattr(reset.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="reset"):
        reset.reset_lab(lab)


def test_reset_first_kills_traffic_left_inside_the_containers(lab):
    reset.reset_lab(lab)
    kills = [c for c in lab.calls if c != "rollback" and c[:2] == ["docker", "exec"] and "python3" in c and "/proc" in " ".join(c)]
    assert {c[2] for c in kills} == {"saferl_attacker1", "saferl_attacker2", "saferl_benign1", "saferl_benign2"}
    assert lab.calls.index(kills[0]) < lab.calls.index("rollback")


def test_traffic_that_cannot_be_stopped_stops_the_reset(lab):
    lab.fail["saferl_benign1"] = (1, "No such container: saferl_benign1")
    with pytest.raises(RuntimeError, match="saferl_benign1"):
        reset.reset_lab(lab)


def test_reset_waits_for_leftover_attacker_sockets_to_finish_before_clearing_conntrack(lab):
    lab.busy["saferl_attacker1"] = 3   # CLOSING/LAST-ACK còn sót sẽ phát gói muộn vào episode sau
    reset.reset_lab(lab)
    probes = lab.socket_probes("saferl_attacker1")
    assert len(probes) == 4
    assert lab.calls.index("rollback") < probes[0]
    assert probes[-1] < lab.index("conntrack", "-F") < lab.index("restart", "saferl_web")


def test_every_traffic_container_is_checked_for_leftover_sockets(lab):
    reset.reset_lab(lab)
    assert {lab.calls[i][2] for i in lab.socket_probes()} == set(reset.TRAFFIC)


def test_sockets_that_never_finish_stop_the_reset_before_the_web_restart(lab):
    lab.busy["saferl_attacker1"] = 10_000
    with pytest.raises(RuntimeError, match="socket.*saferl_attacker1"):
        reset.reset_lab(lab)
    assert not any(c != "rollback" and ("conntrack" in c or "restart" in c) for c in lab.calls)


@pytest.mark.parametrize("stdout", [b"", b"abc", b"-1"])
def test_unreadable_socket_probe_output_stops_the_reset_instead_of_passing(lab, stdout):
    lab.probe_stdout = stdout
    with pytest.raises(RuntimeError, match="socket"):
        reset.reset_lab(lab)
    assert not any(c != "rollback" and "conntrack" in c for c in lab.calls)


def test_failed_socket_probe_stops_the_reset_with_the_reason(lab, monkeypatch):
    def run(cmd, **kw):
        if "/proc/net/tcp" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"python3: not found")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(reset.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="python3: not found"):
        reset.reset_lab(lab)


def test_reset_reports_the_time_spent_waiting_for_sockets(lab):
    lab.busy["saferl_attacker2"] = 2
    steps = reset.reset_lab(lab)
    assert steps["sockets_quiet"] >= 2 * reset.SOCKET_POLL_S


def _count_busy(tmp_path, *lines):
    import sys
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    f = tmp_path / "tcp"
    f.write_text(header + "".join(f"   0: 0100007F:1F90 0100007F:D431 {st} 00000000:00000000 00:00000000 00000000  0 0 1\n"
                                  for st in lines))
    out = subprocess.run([sys.executable, "-c", reset._SOCKETS_SRC, str(f)], capture_output=True, text=True, check=True)
    return int(out.stdout)


@pytest.mark.parametrize("state", ["01", "02", "03", "04", "05", "08", "09", "0B"])
def test_states_that_can_still_send_packets_count_as_busy(tmp_path, state):
    assert _count_busy(tmp_path, state) == 1


@pytest.mark.parametrize("state", ["06", "07", "0A"])
def test_listen_time_wait_and_closed_sockets_do_not_count(tmp_path, state):
    assert _count_busy(tmp_path, state) == 0


def test_busy_sockets_are_counted_across_all_lines(tmp_path):
    assert _count_busy(tmp_path, "0A", "0B", "0B", "09", "06") == 3
