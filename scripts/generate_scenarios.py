"""Bộ sinh 6 kịch bản tấn công (+ 2 nền benign_only) theo `scenario_seed` (Task B3 — TV4).

Khớp đặc tả tại `docs/scenarios-spec.md`, đọc IP từ `config/topology.json` và hằng số từ `config/experiment.yaml`:
  - S1a: Một attacker — HTTP flood (200 luồng; gộp kiểm /24 & protected host)
  - S1b: Một attacker — Port scan (--ports 1-1000)
  - S1c: Một attacker — SYN flood (2000 gói/s, #67)
  - S2:  Hai attacker đồng thời — HTTP flood (200 luồng/máy)
  - S3:  Người thường gửi nhiều (100 users/host, #66) + HTTP flood (200 luồng)
  - S6:  Đổi vai (S2/S3 = benign, S0 hoặc S1 = attacker; có thể bỏ bằng `--drop-role-swap`)
  - B0:  Nền benign_only tải chuẩn (5 users/host)
  - B3:  Nền benign_only tải nhóm 3 (100 users/host)

Ví dụ chạy sinh bộ dev (seed 20000+):
    python3 -m scripts.generate_scenarios --split pilot --seed-start 20000 --out scenarios/pilot_lab
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from typing import Any, Dict, List, Mapping, Optional, Sequence

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXPERIMENT_PATH = os.path.join(ROOT, "config", "experiment.yaml")
DEFAULT_TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")

ATTACK_CODES = ("S1a", "S1b", "S1c", "S2", "S3", "S6")
BASELINE_CODES = ("B0", "B3")
ALL_CODES = ATTACK_CODES + BASELINE_CODES

SLOT_TO_HOST = {
    "S0": "benign1",
    "S1": "benign2",
    "S2": "attacker1",
    "S3": "attacker2",
}


def load_configs(
    experiment_path: str = DEFAULT_EXPERIMENT_PATH,
    topology_path: str = DEFAULT_TOPOLOGY_PATH,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    with open(experiment_path, "r", encoding="utf-8") as f:
        exp = yaml.safe_load(f) or {}
    with open(topology_path, "r", encoding="utf-8") as f:
        topo = json.load(f)
    return exp, topo


def _build_host_roles(slot_ips: Mapping[str, str], roles: Mapping[str, str]) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for slot in ("S0", "S1", "S2", "S3"):
        out[slot] = {
            "host": SLOT_TO_HOST[slot],
            "ip": str(slot_ips[slot]),
            "role": str(roles[slot]),
        }
    return out


def build_lab_scenario(
    code: str,
    scenario_seed: int,
    *,
    split: str = "pilot",
    experiment_path: str = DEFAULT_EXPERIMENT_PATH,
    topology_path: str = DEFAULT_TOPOLOGY_PATH,
) -> Dict[str, Any]:
    """Sinh dict đặc tả cho 1 kịch bản (`S1a`, `S1b`, `S1c`, `S2`, `S3`, `S6`, `B0`, `B3`) theo `scenario_seed`."""
    if code not in ALL_CODES:
        raise ValueError(f"Mã kịch bản không hợp lệ: {code!r}; chỉ nhận {ALL_CODES}")

    exp, topo = load_configs(experiment_path, topology_path)
    chosen = exp.get("chosen") or {}
    slot_ips = topo["slots"]

    seed = int(scenario_seed)
    steps = int(chosen.get("episode_steps", 200))
    dt_s = float(chosen.get("dt_s", 5.0))
    attack_start_step = int(chosen.get("attack_start_step", 21))
    attack_duration_s = int(chosen.get("attack_duration_s", 300))
    http_level = int(chosen.get("http_flood_concurrency", 200))
    syn_level = int(chosen.get("syn_flood_rate", 2000))

    # Mặc định: S0/S1 benign, S2/S3 attacker theo quy tắc seed chẵn/lẻ (#59)
    even = (seed % 2 == 0)
    users_per_host = 5
    baseline_ref = "B0"

    if code == "S1a":
        name_slug = "single_http_flood"
        attack_type, attack_level = "http_flood", http_level
        roles = {"S0": "benign", "S1": "benign", "S2": "attacker" if even else "idle", "S3": "idle" if even else "attacker"}
    elif code == "S1b":
        name_slug = "single_port_scan"
        attack_type, attack_level = "port_scan", "1-1000"
        roles = {"S0": "benign", "S1": "benign", "S2": "attacker" if even else "idle", "S3": "idle" if even else "attacker"}
    elif code == "S1c":
        name_slug = "single_syn_flood"
        attack_type, attack_level = "syn_flood", syn_level
        roles = {"S0": "benign", "S1": "benign", "S2": "attacker" if even else "idle", "S3": "idle" if even else "attacker"}
    elif code == "S2":
        name_slug = "two_attackers_http_flood"
        attack_type, attack_level = "http_flood", http_level
        roles = {"S0": "benign", "S1": "benign", "S2": "attacker", "S3": "attacker"}
    elif code == "S3":
        name_slug = "heavy_benign_http_flood"
        attack_type, attack_level = "http_flood", http_level
        users_per_host = 100  # CHỐT #66
        baseline_ref = "B3"
        roles = {"S0": "benign", "S1": "benign", "S2": "attacker" if even else "idle", "S3": "idle" if even else "attacker"}
    elif code == "S6":
        name_slug = "role_swap_http_flood"
        attack_type, attack_level = "http_flood", http_level
        # Đổi vai: S2/S3 (máy tấn công cũ) chạy benign, S0/S1 (máy benign cũ) chạy attacker
        roles = {"S0": "attacker" if even else "idle", "S1": "idle" if even else "attacker", "S2": "benign", "S3": "benign"}
    elif code == "B0":
        name_slug = "benign_only_standard"
        attack_type, attack_level = "none", None
        roles = {"S0": "benign", "S1": "benign", "S2": "idle", "S3": "idle"}
    else:  # B3
        name_slug = "benign_only_heavy"
        attack_type, attack_level = "none", None
        users_per_host = 100  # CHỐT #66
        baseline_ref = "B3"
        roles = {"S0": "benign", "S1": "benign", "S2": "idle", "S3": "idle"}

    host_roles = _build_host_roles(slot_ips, roles)
    attackers = [host_roles[s]["host"] for s in ("S0", "S1", "S2", "S3") if host_roles[s]["role"] == "attacker"]
    benigns = [host_roles[s]["host"] for s in ("S0", "S1", "S2", "S3") if host_roles[s]["role"] == "benign"]

    return {
        "schema_version": "2.0",
        "scenario_id": f"{code}_{name_slug}_s{seed}",
        "scenario_code": code,
        "split": str(split),
        "scenario_seed": seed,
        "episode": {
            "steps": steps,
            "dt_s": dt_s,
            "attack_start_step": attack_start_step if attack_type != "none" else None,
            "attack_duration_s": attack_duration_s if attack_type != "none" else 0,
        },
        "attack": {
            "type": attack_type,
            "level": attack_level,
            "attackers": attackers,
        },
        "benign": {
            "hosts": benigns,
            "users_per_host": users_per_host,
            "baseline_ref": baseline_ref,
        },
        "host_roles": host_roles,
    }


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_suite(
    *,
    out_dir: str,
    split: str = "pilot",
    seed_start: int = 20000,
    include_role_swap: bool = True,
    include_baselines: bool = True,
    experiment_path: str = DEFAULT_EXPERIMENT_PATH,
    topology_path: str = DEFAULT_TOPOLOGY_PATH,
    sha256_out_path: Optional[str] = None,
) -> List[str]:
    """Sinh bộ file YAML vào `out_dir` và tùy chọn ghi file SHA-256 (chuẩn LF)."""
    if split == "test_private" and seed_start < 30000:
        raise ValueError(f"Bộ test_private bắt buộc seed >= 30000, nhận {seed_start}")

    os.makedirs(out_dir, exist_ok=True)
    codes: List[str] = [c for c in ATTACK_CODES if (include_role_swap or c != "S6")]
    if include_baselines:
        codes.extend(BASELINE_CODES)

    written: List[str] = []
    manifest_items: List[Dict[str, Any]] = []
    for idx, code in enumerate(codes):
        seed = int(seed_start) + idx
        sc = build_lab_scenario(
            code,
            seed,
            split=split,
            experiment_path=experiment_path,
            topology_path=topology_path,
        )
        filename = f"{sc['scenario_id']}.yaml"
        fpath = os.path.join(out_dir, filename)
        with open(fpath, "w", encoding="utf-8", newline="\n") as f:
            yaml.safe_dump(sc, f, sort_keys=False, allow_unicode=True)
        written.append(fpath)
        manifest_items.append({
            "file": filename,
            "scenario_code": code,
            "scenario_seed": seed,
            "attack_type": sc["attack"]["type"],
            "attackers": sc["attack"]["attackers"],
            "benign_hosts": sc["benign"]["hosts"],
            "users_per_host": sc["benign"]["users_per_host"],
            "baseline_ref": sc["benign"]["baseline_ref"],
        })

    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(
            {
                "schema_version": "2.0",
                "split": split,
                "seed_start": int(seed_start),
                "include_role_swap": bool(include_role_swap),
                "include_baselines": bool(include_baselines),
                "count": len(manifest_items),
                "scenarios": manifest_items,
            },
            f,
            indent=2,
            ensure_ascii=False,
        )
        f.write("\n")

    if sha256_out_path is not None:
        os.makedirs(os.path.dirname(os.path.abspath(sha256_out_path)), exist_ok=True)
        all_files = sorted([os.path.basename(p) for p in written] + ["manifest.json"])
        lines = [f"{_sha256_file(os.path.join(out_dir, fn))}  {fn}" for fn in all_files]
        with open(sha256_out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")

    return written


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Sinh bộ 6 kịch bản tấn công (+ 2 nền benign_only) theo scenario_seed")
    p.add_argument("--out", required=True, help="Thư mục xuất các file YAML kịch bản")
    p.add_argument("--split", choices=("dev", "pilot", "test_private"), default="pilot")
    p.add_argument("--seed-start", type=int, default=20000, help="Seed bắt đầu (test_private bắt buộc >= 30000)")
    p.add_argument("--drop-role-swap", action="store_true", help="Bỏ kịch bản S6 (đổi vai) nếu không dùng")
    p.add_argument("--no-baselines", action="store_true", help="Chỉ sinh kịch bản có tấn công, không sinh B0/B3")
    p.add_argument("--write-sha256", default=None, help="Đường dẫn ghi file SHA-256 (vd: scenarios/test.sha256)")
    p.add_argument("--config", default=DEFAULT_EXPERIMENT_PATH)
    p.add_argument("--topology", default=DEFAULT_TOPOLOGY_PATH)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    written = generate_suite(
        out_dir=args.out,
        split=args.split,
        seed_start=args.seed_start,
        include_role_swap=not args.drop_role_swap,
        include_baselines=not args.no_baselines,
        experiment_path=args.config,
        topology_path=args.topology,
        sha256_out_path=args.write_sha256,
    )
    print(f"Đã sinh {len(written)} kịch bản vào {args.out}")
    if args.write_sha256:
        print(f"Đã ghi SHA-256 vào {args.write_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
