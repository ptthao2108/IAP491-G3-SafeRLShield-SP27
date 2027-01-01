"""Unit tests cho bộ sinh 6 kịch bản tấn công (+ 2 nền benign_only) theo scenario_seed (Task B3)."""
from __future__ import annotations

import os
import pytest
import yaml

from scripts.generate_scenarios import (
    ATTACK_CODES,
    BASELINE_CODES,
    build_lab_scenario,
    generate_suite,
)


def test_single_attacker_seed_parity_rule_59():
    sc_even = build_lab_scenario("S1a", 30000, split="test_private")
    sc_odd = build_lab_scenario("S1a", 30001, split="test_private")
    assert sc_even["attack"]["attackers"] == ["attacker1"]
    assert sc_even["host_roles"]["S2"]["role"] == "attacker"
    assert sc_even["host_roles"]["S3"]["role"] == "idle"

    assert sc_odd["attack"]["attackers"] == ["attacker2"]
    assert sc_odd["host_roles"]["S3"]["role"] == "attacker"
    assert sc_odd["host_roles"]["S2"]["role"] == "idle"
    assert sc_even["episode"]["attack_start_step"] == 21
    assert sc_even["episode"]["attack_duration_s"] == 300


def test_syn_flood_and_heavy_benign_match_decisions_66_and_67():
    sc_syn = build_lab_scenario("S1c", 30002, split="test_private")
    assert sc_syn["attack"]["type"] == "syn_flood"
    assert sc_syn["attack"]["level"] == 2000  # #67

    sc_s3 = build_lab_scenario("S3", 30004, split="test_private")
    assert sc_s3["benign"]["users_per_host"] == 100  # #66
    assert sc_s3["benign"]["baseline_ref"] == "B3"

    sc_b3 = build_lab_scenario("B3", 30007, split="test_private")
    assert sc_b3["attack"]["type"] == "none"
    assert sc_b3["benign"]["users_per_host"] == 100
    assert sc_b3["benign"]["baseline_ref"] == "B3"


def test_two_attackers_and_role_swap_s6():
    sc_s2 = build_lab_scenario("S2", 30003, split="test_private")
    assert sc_s2["attack"]["attackers"] == ["attacker1", "attacker2"]
    assert sc_s2["benign"]["hosts"] == ["benign1", "benign2"]

    sc_s6_even = build_lab_scenario("S6", 30006, split="test_private")
    assert sc_s6_even["benign"]["hosts"] == ["attacker1", "attacker2"]
    assert sc_s6_even["host_roles"]["S2"]["role"] == "benign"
    assert sc_s6_even["host_roles"]["S3"]["role"] == "benign"
    assert sc_s6_even["attack"]["attackers"] == ["benign1"]
    assert sc_s6_even["host_roles"]["S0"]["role"] == "attacker"

    sc_s6_odd = build_lab_scenario("S6", 30005, split="test_private")
    assert sc_s6_odd["attack"]["attackers"] == ["benign2"]
    assert sc_s6_odd["host_roles"]["S1"]["role"] == "attacker"


def test_generate_suite_reproducible_and_sha256_lf(tmp_path):
    d1 = os.path.join(str(tmp_path), "run1")
    d2 = os.path.join(str(tmp_path), "run2")
    sha1 = os.path.join(str(tmp_path), "test1.sha256")
    sha2 = os.path.join(str(tmp_path), "test2.sha256")

    files1 = generate_suite(out_dir=d1, split="test_private", seed_start=30000, sha256_out_path=sha1)
    files2 = generate_suite(out_dir=d2, split="test_private", seed_start=30000, sha256_out_path=sha2)
    assert len(files1) == len(ATTACK_CODES) + len(BASELINE_CODES) == 8
    assert open(sha1, "rb").read() == open(sha2, "rb").read()
    assert b"\r\n" not in open(sha1, "rb").read()

    # Kiểm định dạng mỗi dòng SHA-256 (64 hex + 2 khoảng trắng + tên file)
    lines = open(sha1, encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 9  # 8 YAML + manifest.json
    for line in lines:
        digest, fname = line.split("  ")
        assert len(digest) == 64
        assert os.path.isfile(os.path.join(d1, fname))

    # Kiểm đọc lại 1 YAML đảm bảo không chứa action phòng thủ (SPEC §11)
    with open(files1[0], encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    assert "host_roles" in doc and "action" not in doc and "policy" not in doc


def test_generate_suite_drop_role_swap_and_seed_guard(tmp_path):
    d = os.path.join(str(tmp_path), "no_s6")
    files = generate_suite(out_dir=d, split="pilot", seed_start=20000, include_role_swap=False)
    assert len(files) == 7  # 5 attack + 2 baselines
    assert all("S6_" not in os.path.basename(p) for p in files)

    with pytest.raises(ValueError, match="seed >= 30000"):
        generate_suite(out_dir=os.path.join(str(tmp_path), "bad"), split="test_private", seed_start=1000)
