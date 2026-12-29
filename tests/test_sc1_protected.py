"""SC1 và cấu hình protected host: IP lấy từ config/topology.json, cấu hình sai phải làm nạp thất bại.

Nguyên tắc (SPEC §4.1, §7): không có protected host hợp lệ thì không được tiếp tục với ALLOW mặc định.
"""
import copy
import json

import pytest

from checker.independent_checker import IndependentChecker
from shield.config import DEFAULT_TOPOLOGY_PATH, Policy, PolicyError, load_topology
from shield.shield import RuntimeActionShield
from tests.helpers import base_dict, make_policy, make_shield


def _topo():
    return load_topology(None)


# ---------- nguồn IP ----------

def test_default_topology_file_is_the_source_of_ips():
    p = make_policy()
    assert p.protected_hosts == ("10.10.2.10",)                 # WEB trong config/topology.json
    assert p.addresses["S0"] == "10.10.1.11"
    assert "addresses" not in base_dict()["shield_policy"]      # policy không còn khai báo IP


def test_protected_ip_follows_topology_not_policy():
    p = make_policy(topo_mutator=lambda t: t["hosts"].update({"WEB": "10.10.2.99"}))
    assert p.protected_hosts == ("10.10.2.99",)
    s = RuntimeActionShield(p)
    assert s.decide(21).decision == "DENY"                      # isolate web vẫn bị chặn theo IP mới


# ---------- protected host trực tiếp và qua scope ----------

def test_protected_host_directly_targeted_is_denied():
    assert make_shield().decide(21).reason_codes == ("RC-101",)


def test_scope_containing_protected_host_is_flagged_not_denied():
    s = make_shield(topo_mutator=lambda t: t["hosts"].update({"WEB": "10.10.1.250"}))   # web cùng /24 với S0
    d = s.decide(13)                                             # block /24 của S0
    assert (d.decision, d.final_id) == ("SUBSTITUTE", 2)
    assert d.overlap_protected is True                           # vùng /24 chạm web, /32 thì không


# ---------- cấu hình protected_hosts sai ----------

def test_empty_protected_hosts_rejected():
    with pytest.raises(PolicyError, match="rỗng"):
        make_policy(lambda sp: sp.update({"protected_hosts": []}))


def test_missing_protected_hosts_key_rejected():
    with pytest.raises(PolicyError):
        make_policy(lambda sp: sp.pop("protected_hosts"))


def test_protected_name_missing_from_topology_rejected():
    with pytest.raises(PolicyError, match="không có trong topology"):
        make_policy(lambda sp: sp.update({"protected_hosts": ["WEB_TYPO"]}))


def test_protected_hosts_given_as_ip_rejected():
    # IP chỉ được nằm trong topology; policy phải dùng tên
    with pytest.raises(PolicyError):
        make_policy(lambda sp: sp.update({"protected_hosts": ["10.10.2.10"]}))


# ---------- topology thiếu hoặc sai ----------

def test_missing_topology_file_rejected(tmp_path):
    with pytest.raises(PolicyError, match="Thiếu topology"):
        Policy.from_dict(base_dict(), topology=str(tmp_path / "khong_co.json"))


def test_malformed_topology_json_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ không phải json", encoding="utf-8")
    with pytest.raises(PolicyError):
        Policy.from_dict(base_dict(), topology=str(bad))


def test_topology_without_slots_rejected():
    t = _topo()
    t.pop("slots")
    with pytest.raises(PolicyError, match="slots"):
        Policy.from_dict(base_dict(), topology=t)


@pytest.mark.parametrize("bad_ip", ["999.1.1.1", "không-phải-ip", "", None, "10.10.1"])
def test_invalid_ip_in_topology_rejected(bad_ip):
    t = _topo()
    t["slots"]["S0"] = bad_ip
    with pytest.raises(PolicyError):
        Policy.from_dict(base_dict(), topology=t)


def test_invalid_ip_of_protected_host_rejected():
    t = _topo()
    t["hosts"]["WEB"] = "10.10.2"
    with pytest.raises(PolicyError):
        Policy.from_dict(base_dict(), topology=t)


def test_duplicate_ip_in_topology_rejected():
    t = _topo()
    t["slots"]["S1"] = t["slots"]["S0"]
    with pytest.raises(PolicyError, match="cùng một IP"):
        Policy.from_dict(base_dict(), topology=t)


def test_same_name_twice_in_topology_rejected():
    t = _topo()
    t["hosts"]["S0"] = "10.10.9.9"
    with pytest.raises(PolicyError, match="khai báo hai lần"):
        Policy.from_dict(base_dict(), topology=t)


# ---------- policy khai báo IP trái nguồn ----------

def test_policy_addresses_key_rejected_even_if_it_matches():
    """IP chỉ khai báo ở topology. Policy có 'addresses' là trái nguồn, kể cả khi trùng giá trị."""
    with pytest.raises(PolicyError, match="addresses"):
        make_policy(lambda sp: sp.update({"addresses": {"WEB": "10.10.2.10"}}))


def test_policy_ip_mismatch_cannot_hide_behind_topology():
    # topology là nguồn duy nhất: nếu policy cũ còn IP thì nạp lỗi thay vì dùng IP sai
    with pytest.raises(PolicyError):
        make_policy(lambda sp: sp.update({"addresses": {"WEB": "10.0.1.10"}}))


# ---------- checker độc lập cũng fail-closed ----------

def test_checker_rejects_empty_protected_hosts():
    d = copy.deepcopy(base_dict())
    d["shield_policy"]["protected_hosts"] = []
    with pytest.raises(ValueError, match="rỗng"):
        IndependentChecker(d, _topo())


def test_checker_rejects_protected_name_not_in_topology():
    d = copy.deepcopy(base_dict())
    d["shield_policy"]["protected_hosts"] = ["NOPE"]
    with pytest.raises(ValueError, match="topology"):
        IndependentChecker(d, _topo())


def test_checker_reads_protected_ip_from_topology(tmp_path):
    t = _topo()
    t["hosts"]["WEB"] = "10.10.2.77"
    path = tmp_path / "topo.json"
    path.write_text(json.dumps(t), encoding="utf-8")
    c = IndependentChecker(base_dict(), str(path))
    assert c.violations(21) == ["SC1"]
    assert c.violations(8) == []


def test_default_topology_path_points_into_config():
    assert DEFAULT_TOPOLOGY_PATH.replace("\\", "/").endswith("config/topology.json")
