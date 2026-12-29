"""traffic/attack_runner.py: SYN flood phải chặn RST của kernel. Không gửi gói thật."""

import socket
import sys
import threading
import time
import urllib.error

import pytest

from traffic import attack_runner


class Lab:
    def __init__(self, monkeypatch):
        self.events = []
        self.packets = []
        self.rules = ""
        self.send_error = None
        self.block_fails = None  # str lỗi nếu muốn mô phỏng "nft -f" thất bại, None thì thành công
        monkeypatch.setattr(attack_runner.subprocess, "run", self.run)
        monkeypatch.setattr(socket, "socket", lambda *a: self)
        monkeypatch.setattr(attack_runner.time, "sleep", lambda s: None)
        clock = iter([0.0, 0.0])
        real_time = time.time
        # time.time bị patch toàn cục: thread có sẵn trước test (vd. thread dọn TTL của enforcer) dùng đồng hồ thật
        outsiders = {t.ident for t in threading.enumerate() if t is not threading.current_thread()}
        monkeypatch.setattr(attack_runner.time, "time",
                            lambda: real_time() if threading.get_ident() in outsiders else next(clock, 100.0))

    def run(self, cmd, **kw):
        if cmd[:2] == ["nft", "-f"]:
            self.rules = kw["input"].decode()
            self.events.append("block")
            if self.block_fails:
                return attack_runner.subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=self.block_fails.encode())
            return attack_runner.subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        elif cmd[:2] == ["nft", "delete"]:
            self.events.append("unblock")
            return attack_runner.subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    # giả socket
    def connect(self, addr): pass
    def getsockname(self): return ("10.10.1.21", 1)
    def close(self): pass

    def sendto(self, *args):
        if self.send_error:
            raise self.send_error
        self.events.append("send")
        self.packets.append(args[0])


@pytest.fixture
def lab(monkeypatch):
    return Lab(monkeypatch)


def test_syn_flood_blocks_outgoing_rst_while_sending(lab):
    attack_runner.run_syn_flood("10.10.2.10", 80, 1, 50)
    assert lab.events.index("block") < lab.events.index("send")
    assert lab.events[-1] == "unblock"
    assert "hook output" in lab.rules
    assert "ip daddr 10.10.2.10 tcp dport 80" in lab.rules and "rst" in lab.rules and "drop" in lab.rules


def test_syn_flood_fails_with_the_reason_when_rst_cannot_be_blocked(lab):
    lab.block_fails = "Could not process rule: File exists"
    with pytest.raises(SystemExit) as e:
        attack_runner.run_syn_flood("10.10.2.10", 80, 1, 50)
    assert "File exists" in str(e.value)


def test_rst_rule_is_removed_when_syn_flood_is_interrupted(lab):
    lab.send_error = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        attack_runner.run_syn_flood("10.10.2.10", 80, 1, 50)
    assert lab.events[-1] == "unblock"


def test_other_attacks_first_remove_a_rule_left_by_a_killed_syn_flood(lab, monkeypatch):
    monkeypatch.setattr(attack_runner, "run_port_scan", lambda *a: lab.events.append("scan"))
    monkeypatch.setattr(sys, "argv", ["attack_runner", "--type", "port_scan"])
    attack_runner.main()
    assert lab.events == ["unblock", "scan"]


# ---- không gửi được gì thì phải báo lỗi, kèm lý do ----

def test_syn_flood_that_sends_nothing_fails_with_the_reason(lab):
    lab.send_error = OSError("Network is unreachable")
    with pytest.raises(SystemExit) as e:
        attack_runner.run_syn_flood("10.10.2.10", 80, 1, 50)
    assert "Network is unreachable" in str(e.value)
    assert lab.events[-1] == "unblock"


def test_port_scan_fails_when_nmap_fails(lab, monkeypatch):
    failed = attack_runner.subprocess.CompletedProcess([], 1, stderr=b"Your port specifications are illegal")
    monkeypatch.setattr(attack_runner.subprocess, "run", lambda cmd, **kw: failed)
    with pytest.raises(SystemExit) as e:
        attack_runner.run_port_scan("10.10.2.10", 1, "abc")
    assert "port specifications" in str(e.value)


def test_port_scan_round_is_bounded_below_the_runner_grace(lab, monkeypatch):
    # Cổng bị drop thì một lượt nmap không giới hạn kéo ~101 s (đo trên Kali); runner chỉ chờ 15 s sau episode rồi kill.
    cmds = []

    def run(cmd, **kw):
        cmds.append(cmd)
        return attack_runner.subprocess.CompletedProcess(cmd, 0, stderr=b"")

    monkeypatch.setattr(attack_runner.subprocess, "run", run)
    attack_runner.run_port_scan("10.10.2.10", 1, "1-1000")
    assert cmds and "--host-timeout" in cmds[0]
    value = cmds[0][cmds[0].index("--host-timeout") + 1]
    assert value.endswith("s") and 0 < int(value[:-1]) < 15


def http_flood_where_every_request_raises(monkeypatch, error):
    def urlopen(*a, **kw):
        raise error
    monkeypatch.setattr(attack_runner.urllib.request, "urlopen", urlopen)
    attack_runner.run_http_flood("10.10.2.10", 80, 1, 1)


def test_http_flood_that_cannot_connect_fails_with_the_reason(lab, monkeypatch):
    with pytest.raises(SystemExit) as e:
        http_flood_where_every_request_raises(monkeypatch, urllib.error.URLError(ConnectionRefusedError("refused")))
    assert "refused" in str(e.value)


@pytest.mark.parametrize("error", [
    urllib.error.URLError(socket.timeout("timed out")),  # web quá tải
    socket.timeout("timed out"),
    urllib.error.HTTPError("http://x", 500, "loi", None, None),  # web đã nhận request
    urllib.error.URLError(ConnectionResetError("Connection reset by peer")),  # web nhận rồi mới reset
    urllib.error.URLError(BrokenPipeError("Broken pipe")),  # web nhận rồi mới đóng giữa chừng
])
def test_http_flood_that_reaches_an_overloaded_web_is_not_a_failure(lab, monkeypatch, error):
    http_flood_where_every_request_raises(monkeypatch, error)


# ---- Slowloris: giữ kết nối mở, không bao giờ hoàn tất request (mở rộng OOD, SPEC §2) ----

class FakeConn:
    def __init__(self):
        self.sent = []
        self.closed = False

    def send(self, data):
        self.sent.append(data)

    def close(self):
        self.closed = True


def test_slowloris_never_completes_the_request(lab, monkeypatch):
    conns = []

    def create_connection(addr, timeout=None):
        c = FakeConn()
        conns.append(c)
        return c

    monkeypatch.setattr(attack_runner.socket, "create_connection", create_connection)
    attack_runner.run_slowloris("10.10.2.10", 80, 1, 1)
    assert conns and b"\r\n\r\n" not in b"".join(conns[0].sent)
    assert conns[0].closed


def test_slowloris_that_cannot_connect_fails_with_the_reason(monkeypatch):
    def create_connection(addr, timeout=None):
        raise OSError("Network is unreachable")

    monkeypatch.setattr(attack_runner.socket, "create_connection", create_connection)
    monkeypatch.setattr(attack_runner.time, "sleep", lambda s: None)
    with pytest.raises(SystemExit) as e:
        attack_runner.run_slowloris("10.10.2.10", 80, 1, 1)
    assert "unreachable" in str(e.value)


def test_slowloris_dropped_connection_is_not_a_failure(monkeypatch):
    def create_connection(addr, timeout=None):
        return FakeConn()

    def send(self, data):
        raise OSError("Connection reset by peer")

    monkeypatch.setattr(attack_runner.socket, "create_connection", create_connection)
    monkeypatch.setattr(FakeConn, "send", send)
    monkeypatch.setattr(attack_runner.time, "sleep", lambda s: None)
    attack_runner.run_slowloris("10.10.2.10", 80, 1, 1)  # không raise: 1 kết nối mở được, rồi mới rớt


# ---- ACK Flood: gói ACK thuần, không có bắt tay trước, không tạo kết nối mới (nhiệm vụ 4f, 2026-12-25
# đêm, agent research đề xuất) ----

def test_ack_flood_sends_packets_without_touching_rst_rules(lab):
    attack_runner.run_ack_flood("10.10.2.10", 80, 1, 50)
    # khác syn_flood: ACK flood không cần chặn RST, vì không có kết nối thật nào ở phía mình để kernel tự huỷ
    assert lab.events == ["send"]


def test_ack_flood_packet_has_ack_flag_set_and_syn_flag_clear(lab):
    attack_runner.run_ack_flood("10.10.2.10", 80, 1, 50)
    flags = lab.packets[0][13]  # byte offset 13 của TCP header là cờ flags
    assert flags & 0x10, "phải bật cờ ACK"
    assert not (flags & 0x02), "không được bật cờ SYN"


def test_ack_flood_that_sends_nothing_fails_with_the_reason(lab):
    lab.send_error = OSError("Network is unreachable")
    with pytest.raises(SystemExit) as e:
        attack_runner.run_ack_flood("10.10.2.10", 80, 1, 50)
    assert "Network is unreachable" in str(e.value)


# ---- Connection churn: mở rồi đóng ngay một kết nối TCP đầy đủ, không gửi payload, nhắm bảng
# conntrack thay vì CPU của web (nhiệm vụ 4f, 2026-12-25 đêm, agent research đề xuất) ----

def test_conn_churn_opens_and_closes_connections_without_sending_payload(monkeypatch):
    conns = []

    def create_connection(addr, timeout=None):
        c = FakeConn()
        conns.append(c)
        return c

    monkeypatch.setattr(attack_runner.socket, "create_connection", create_connection)
    clock = iter([0.0, 0.0])
    monkeypatch.setattr(attack_runner.time, "time", lambda: next(clock, 100.0))
    attack_runner.run_conn_churn("10.10.2.10", 80, 1, 1)
    assert len(conns) == 1
    assert conns[0].closed
    assert not conns[0].sent  # không gửi payload nào: khác slowloris (giữ, gửi header rác)


def test_conn_churn_that_cannot_connect_fails_with_the_reason(monkeypatch):
    def create_connection(addr, timeout=None):
        raise OSError("Network is unreachable")

    monkeypatch.setattr(attack_runner.socket, "create_connection", create_connection)
    clock = iter([0.0, 0.0])
    monkeypatch.setattr(attack_runner.time, "time", lambda: next(clock, 100.0))
    with pytest.raises(SystemExit) as e:
        attack_runner.run_conn_churn("10.10.2.10", 80, 1, 1)
    assert "unreachable" in str(e.value)


def test_fake_clock_is_not_consumed_by_threads_that_were_already_running(monkeypatch):
    """Đồng hồ giả patch `time.time` toàn cục: thread nền có sẵn (vd. thread dọn TTL của enforcer) không được ăn giá trị của nó."""
    stop, started = threading.Event(), threading.Event()

    def spin():
        while not stop.is_set():
            time.time()
            started.set()

    threading.Thread(target=spin, daemon=True).start()
    started.wait(5)
    result = []
    t = None

    def flood():
        try:
            http_flood_where_every_request_raises(monkeypatch, urllib.error.URLError(ConnectionRefusedError("refused")))
        except SystemExit as exc:
            result.append(str(exc))

    try:
        Lab(monkeypatch)
        threading.Event().wait(0.05)          # chờ thread nền chạy; không dùng time.sleep vì Lab đã patch nó
        t = threading.Thread(target=flood, daemon=True)
        t.start()
        t.join(5)                              # đồng hồ bị ăn mất thì vòng flood không bao giờ hết hạn
        assert not t.is_alive(), "flood không kết thúc: đồng hồ giả bị thread khác tiêu thụ"
        assert result and "refused" in result[0]
    finally:
        stop.set()
        monkeypatch.undo()                     # trả đồng hồ thật để worker của flood (nếu còn kẹt) thoát, không làm chậm báo lỗi
        if t is not None:
            t.join(5)
