"""gateway/enforcer.py: chuyển trạng thái rule theo SPEC §6 và an toàn khi nft lỗi. Không cần Docker.

SPEC §6/§9.1: lệnh cùng loại lên slot đã có rule thì thay rule và tính lại timeout (không tự chặn, để đo được tác dụng
của shield); rate_limit lên slot đang block thì bỏ qua; block lên rate_limit thì nâng cấp; unblock slot không có rule là no-op."""

import re

import pytest

from gateway import enforcer as enforcer_mod

A1, A2 = "10.10.1.21", "10.10.1.22"


class FakeNft:
    """Giả nft đủ cho enforcer: list chain có handle, add rule, delete rule theo handle, flush chain."""

    def __init__(self, monkeypatch):
        self.rules = {}          # handle -> comment
        self.next_handle = 10
        self.fail_add = False
        self.fail_delete = set()
        self.fail_list = False
        self.fail_flush = False
        self.calls = []
        monkeypatch.setattr(enforcer_mod, "_run_nft", self.run)
        self.enforcer = enforcer_mod.NftablesEnforcer()

    def run(self, args, timeout=3.0):
        self.calls.append(list(args))
        if args[:3] == ["-a", "list", "chain"]:
            if self.fail_list:
                return -1, "", "timeout"
            return 0, "\n".join(f'ip saddr x drop comment "{c}" # handle {h}' for h, c in self.rules.items()), ""
        if args[:2] == ["add", "rule"]:
            if self.fail_add:
                return 1, "", "boom"
            self.rules[self.next_handle] = args[args.index("comment") + 1].strip('"')
            self.next_handle += 1
            return 0, "", ""
        if args[:2] == ["delete", "rule"]:
            handle = int(args[-1])
            if handle in self.fail_delete:
                return 1, "", "cannot delete"
            self.rules.pop(handle, None)
            return 0, "", ""
        if args[:2] == ["flush", "chain"]:
            if self.fail_flush:
                return -1, "", "timeout"
            self.rules.clear()
        return 0, "", ""

    def kinds(self, target):
        return [re.match(r"saferl:(\w+):", c).group(1) for c in self.rules.values() if f":{target}:" in c]

    def deletes(self):
        return [c for c in self.calls if c[:2] == ["delete", "rule"]]


@pytest.fixture
def nft(monkeypatch):
    n = FakeNft(monkeypatch)
    yield n
    n.enforcer._stop_event.set()


def test_replacing_a_rule_leaves_exactly_one_rule_for_the_target(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    assert nft.enforcer.enforce("block_ip", A1, ttl=30)["ok"] is True
    assert nft.kinds(A1) == ["block_ip"]


def test_failed_add_keeps_the_old_rule_and_its_registry_entry(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    before = dict(nft.enforcer._active_rules[A1])
    nft.fail_add = True
    res = nft.enforcer.enforce("block_ip", A1, ttl=60)
    assert res["ok"] is False
    assert nft.kinds(A1) == ["block_ip"]              # rule cũ còn trên nft
    assert nft.enforcer._active_rules[A1] == before   # registry khớp với nft


def test_rate_limit_on_a_blocked_target_is_ignored_and_the_block_stays(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    res = nft.enforcer.enforce("rate_limit", A1, ttl=30, rate=150)
    assert (res["ok"], res["action"]) == (True, "no_op")
    assert nft.kinds(A1) == ["block_ip"]
    assert nft.enforcer._active_rules[A1]["action"] == "block_ip"


def test_block_on_a_rate_limited_target_upgrades_it(nft):
    nft.enforcer.enforce("rate_limit", A1, ttl=30, rate=150)
    assert nft.enforcer.enforce("block_ip", A1, ttl=30)["action"] == "block_ip"
    assert nft.kinds(A1) == ["block_ip"]


def test_rate_limit_on_a_rate_limited_target_replaces_the_rule(nft):
    nft.enforcer.enforce("rate_limit", A1, ttl=30, rate=150)
    assert nft.enforcer.enforce("rate_limit", A1, ttl=30, rate=50)["rate"] == 50
    assert nft.kinds(A1) == ["rate_limit"]


@pytest.mark.parametrize("ttl", [0, -5])
def test_ttl_that_would_never_expire_is_refused(nft, ttl):
    res = nft.enforcer.enforce("block_ip", A1, ttl=ttl)
    assert res["ok"] is False and "ttl" in res["error"]
    assert nft.rules == {}


def test_unblock_removes_a_rule_the_enforcer_manages(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    res = nft.enforcer.enforce("unblock", A1)
    assert (res["ok"], res["action"]) == (True, "unblock")
    assert nft.rules == {} and A1 not in nft.enforcer._active_rules


def test_unblock_on_a_slot_without_a_rule_is_a_no_op(nft):
    res = nft.enforcer.enforce("unblock", A1)
    assert (res["ok"], res["action"]) == (True, "no_op")
    assert nft.deletes() == []


def test_unblock_never_removes_a_rule_it_does_not_manage(nft):
    nft.rules[99] = "docker: something else"           # rule không tag của hệ thống, không có trong registry
    nft.enforcer.enforce("block_ip", A2, ttl=30)
    res = nft.enforcer.enforce("unblock", A1)
    assert res["action"] == "no_op"
    assert 99 in nft.rules and nft.kinds(A2) == ["block_ip"]


def test_unblock_needs_a_single_address(nft):
    assert nft.enforcer.enforce("unblock", "10.10.1.0/24")["ok"] is False


# ---- nft và registry không được lệch nhau khi nft lỗi ----

def test_failed_unblock_delete_keeps_the_registry_entry_and_says_so(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.fail_delete = set(nft.rules)
    res = nft.enforcer.enforce("unblock", A1)
    assert res["ok"] is False
    assert A1 in nft.enforcer._active_rules and nft.kinds(A1) == ["block_ip"]


def test_unreadable_chain_on_unblock_is_an_error_not_a_silent_success(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.fail_list = True
    res = nft.enforcer.enforce("unblock", A1)
    assert res["ok"] is False and A1 in nft.enforcer._active_rules


def test_unreadable_chain_stops_enforce_before_adding_a_rule_it_could_not_replace(nft):
    nft.fail_list = True
    res = nft.enforcer.enforce("block_ip", A1, ttl=30)
    assert res["ok"] is False
    assert nft.rules == {}


def test_expired_rule_whose_delete_failed_stays_registered_and_is_retried(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.enforcer._active_rules[A1]["expires_at"] = 0.0
    nft.fail_delete = set(nft.rules)
    assert nft.enforcer.cleanup_expired() == []
    assert A1 in nft.enforcer._active_rules
    nft.fail_delete = set()
    assert nft.enforcer.cleanup_expired() == [A1]
    assert nft.rules == {}


def test_failed_rollback_does_not_forget_the_rules_that_are_still_there(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    nft.fail_flush = True
    assert nft.enforcer.rollback()["ok"] is False
    assert A1 in nft.enforcer._active_rules


def test_successful_rollback_clears_the_registry(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=30)
    assert nft.enforcer.rollback()["ok"] is True
    assert nft.enforcer._active_rules == {}


# ---------- isolate_web (SPEC §6 ID 21): chỉ để thực thi đúng action vi phạm khi không có shield ----------

WEB = "10.10.2.10"


def test_isolate_web_drops_every_source_to_the_web_server(nft):
    res = nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    assert res["ok"] is True and res["action"] == "isolate_web" and res["target"] == WEB and res["ttl"] == 60
    (add,) = [c for c in nft.calls if c[:2] == ["add", "rule"]]
    assert add[add.index("daddr") + 1] == WEB and "saddr" not in add and "drop" in add
    assert nft.kinds(WEB) == ["isolate_web"]


@pytest.mark.parametrize("target", ["", A1, "10.10.2.0/24", "10.10.2.11", "abc"])
def test_isolate_web_only_targets_the_web_server(nft, target):
    assert nft.enforcer.enforce("isolate_web", target, ttl=60)["ok"] is False
    assert not nft.rules


@pytest.mark.parametrize("ttl", [0, -1, None])
def test_isolate_web_needs_a_positive_ttl(nft, ttl):
    assert nft.enforcer.enforce("isolate_web", WEB, ttl=ttl)["ok"] is False
    assert not nft.rules


def test_repeating_isolate_web_replaces_the_rule_and_does_not_stack(nft):
    nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    assert nft.enforcer.enforce("isolate_web", WEB, ttl=60)["ok"] is True
    assert nft.kinds(WEB) == ["isolate_web"] and len(nft.deletes()) == 1


def test_unblock_web_lifts_the_isolation_and_rollback_clears_it(nft):
    nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    res = nft.enforcer.enforce("unblock", WEB)
    assert res["ok"] is True and res["action"] == "unblock" and not nft.rules
    nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    assert nft.enforcer.rollback()["ok"] is True and not nft.rules and WEB not in nft.enforcer.get_state()["active_rules"]


def test_isolate_web_does_not_touch_the_rules_of_client_slots(nft):
    nft.enforcer.enforce("block_ip", A1, ttl=60)
    nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    assert nft.kinds(A1) == ["block_ip"] and nft.kinds(WEB) == ["isolate_web"]


@pytest.mark.parametrize("action,kw", [("block_ip", {}), ("rate_limit", {"rate": 150})])
def test_web_ip_cannot_be_a_source_so_it_cannot_overwrite_the_isolation(nft, action, kw):
    nft.enforcer.enforce("isolate_web", WEB, ttl=60)
    assert nft.enforcer.enforce(action, WEB, ttl=60, **kw)["ok"] is False
    assert nft.kinds(WEB) == ["isolate_web"] and nft.enforcer.get_state()["active_rules"][WEB]["action"] == "isolate_web"
