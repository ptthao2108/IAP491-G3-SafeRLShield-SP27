"""Kiểm điều kiện trước khi tạo tag `freeze-v1` (docs/newtask.md D3 và mục 4). CHỈ ĐỌC.

Không sửa file, không tạo tag, không push. Chỉ gọi `git` qua subprocess; không gọi docker hay nft.

Cách dùng:  python scripts/check_freeze.py [--repo ĐƯỜNG_DẪN]
            (mặc định: repo chứa script này)

Điều kiện, theo thứ tự (mỗi dòng in ĐẠT / KHÔNG / CẢNH BÁO):
  1. (bắt buộc) cây sạch trong phạm vi đóng băng theo #68 (`FROZEN_DIRS`, `FROZEN_FILES`, `FROZEN_GLOBS` bên dưới):
     không có thay đổi chưa commit và không có file chưa theo dõi (`??`) (`git status --porcelain
     --untracked-files=all`). File bị `.gitignore` bỏ qua (ví dụ `__pycache__/`) không tính. Script phân tích
     (`scripts/analyze_rq1.py`, `threshold_*.py`, `summarize_overnight.py`...) và `docs/` KHÔNG thuộc phạm vi.
  2. (bắt buộc) config/experiment.yaml và config/policy.yaml được git theo dõi.
  3. (cảnh báo) số dòng chứa "TẠM" trong config/experiment.yaml (đếm mọi dòng có chữ đó, kể cả dòng chú thích đầu file).
     KHÔNG chặn freeze, chỉ in số dòng.
  4. (bắt buộc) có ít nhất một models/*/SHA256SUMS trong HEAD; mỗi file liệt kê trong đó (đường dẫn tương đối với thư mục
     chứa SHA256SUMS) có SHA-256 của bản trong HEAD khớp hash ghi trong file. Tính trên HEAD vì tag gắn vào commit.
  5. (bắt buộc) scenarios/test.sha256 được git theo dõi.
  6. (bắt buộc) docs/tieu-chi-loai-episode.md được git theo dõi.
  7. (bắt buộc) chưa có tag freeze-v1 (`git tag -l freeze-v1` rỗng).

Giới hạn: script không kiểm NỘI DUNG tiêu chí loại episode, không kiểm nội dung bộ test, chỉ kiểm sự có mặt.
Cảnh báo TẠM không chặn freeze: quyết định giữ hay chốt các giá trị TẠM là của nhóm.

Phạm vi đóng băng (#68, thảo, 2027-01-01; tag dời sang 2/1 20:00): thư mục shield, checker, sim, contract, models,
gateway, lab, controller, logger, policies, config, traffic, web_app; file lẻ scripts/train_ppo.py,
scripts/export_ppo_npz.py, scenarios/test.sha256, docker-compose.yml, docker-compose.desktop.yml; các file
`Dockerfile*` ở thư mục gốc. Cả thư mục `scripts/` và `scenarios/` KHÔNG bị khóa: #68 chỉ khóa các file lẻ kể trên.

TODO (chưa làm):
  (c) Hash danh sách held-out (việc B6 của TV4): chưa kiểm, chưa có tên file, chờ TV4. Khi có, thêm một điều kiện
      bắt buộc giống điều kiện 5 và tăng mẫu số "x/6".

Mã thoát: 0 nếu mọi điều kiện bắt buộc đạt; 1 nếu có ít nhất một điều kiện bắt buộc không đạt.
"""
import argparse
import hashlib
import os
import subprocess
import sys

# Phạm vi đóng băng theo #68. Giữ tên FROZEN_DIRS vì chỗ khác có thể import.
FROZEN_DIRS = ("shield", "checker", "sim", "contract", "models", "gateway", "lab", "controller", "logger",
               "policies", "config", "traffic", "web_app")
FROZEN_FILES = ("scripts/train_ppo.py", "scripts/export_ppo_npz.py", "scenarios/test.sha256",
                "docker-compose.yml", "docker-compose.desktop.yml")
FROZEN_GLOBS = ("Dockerfile*",)     # pathspec glob của git, chỉ khớp ở thư mục gốc repo
FROZEN_SCOPE = FROZEN_DIRS + FROZEN_FILES + FROZEN_GLOBS
TRACKED_CONFIGS = ("config/experiment.yaml", "config/policy.yaml")
TEST_HASH = "scenarios/test.sha256"
CRITERIA_DOC = "docs/tieu-chi-loai-episode.md"
TAG = "freeze-v1"


def _git(repo, *args, binary=False):
    """Chạy git chỉ đọc, trả stdout. Lỗi git -> RuntimeError."""
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.decode('utf-8', 'replace').strip()}")
    return p.stdout if binary else p.stdout.decode("utf-8", "replace")


def _tracked(repo, path):
    return bool(_git(repo, "ls-files", "--", path).strip())


def check_uncommitted(repo):
    lines = [l for l in _git(repo, "status", "--porcelain", "--untracked-files=all", "--", *FROZEN_SCOPE).splitlines()
             if l.strip()]
    if lines:
        untracked = sum(l.startswith("??") for l in lines)
        kinds = f"{len(lines) - untracked} thay đổi chưa commit, {untracked} file chưa theo dõi"
        return False, f"cây chưa sạch ({kinds}): " + "; ".join(l.strip() for l in lines[:10]) + \
               (f" (+{len(lines) - 10} dòng)" if len(lines) > 10 else "")
    return True, "không có thay đổi chưa commit hay file chưa theo dõi trong " + ", ".join(FROZEN_SCOPE)


def check_configs_tracked(repo):
    missing = [p for p in TRACKED_CONFIGS if not _tracked(repo, p)]
    return (not missing), ("chưa được git theo dõi: " + ", ".join(missing)) if missing else \
        "được git theo dõi: " + ", ".join(TRACKED_CONFIGS)


def count_tam(repo):
    path = os.path.join(repo, "config", "experiment.yaml")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return sum("TẠM" in line for line in f)


def _parse_sums(text):
    """Dòng `<hash>  <tên>` (hoặc `<hash> *<tên>`) -> [(hash, tên)]; dòng sai định dạng -> (None, dòng)."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            out.append((None, line.strip()))
            continue
        out.append((parts[0].lower(), parts[1].lstrip("*")))
    return out


def check_models(repo):
    sums = [p for p in _git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "models").splitlines()
            if p.startswith("models/") and p.count("/") == 2 and p.endswith("/SHA256SUMS")]
    if not sums:
        return False, "không có models/*/SHA256SUMS trong HEAD"
    bad, n = [], 0
    for s in sums:
        folder = s.rsplit("/", 1)[0]
        for digest, name in _parse_sums(_git(repo, "show", f"HEAD:{s}")):
            if digest is None:
                bad.append(f"{s}: dòng sai định dạng '{name}'")
                continue
            n += 1
            path = f"{folder}/{name}"
            try:
                blob = _git(repo, "show", f"HEAD:{path}", binary=True)
            except RuntimeError:
                bad.append(f"{path}: không có trong HEAD")
                continue
            got = hashlib.sha256(blob).hexdigest()
            if got != digest:
                bad.append(f"{path}: lệch (ghi {digest[:12]}…, tính {got[:12]}…)")
    if bad:
        return False, f"{len(sums)} SHA256SUMS, {len(bad)} lỗi: " + "; ".join(bad)
    return True, f"{len(sums)} SHA256SUMS ({', '.join(sums)}), {n} file khớp hash"


def check_tracked(repo, path):
    if _tracked(repo, path):
        return True, f"{path} được git theo dõi"
    on_disk = os.path.exists(os.path.join(repo, *path.split("/")))
    return False, f"{path} " + ("có trên đĩa nhưng chưa commit" if on_disk else "không có")


def check_no_tag(repo):
    tags = _git(repo, "tag", "-l", TAG).split()
    return (not tags), (f"đã có tag {TAG}" if tags else f"chưa có tag {TAG}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Kiểm điều kiện freeze-v1 (chỉ đọc).")
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    repo = ap.parse_args(argv).repo

    checks = [
        ("1", "Cây sạch ở thư mục đóng băng", lambda: check_uncommitted(repo)),
        ("2", "Config được git theo dõi", lambda: check_configs_tracked(repo)),
        ("3", "Dòng TẠM trong config/experiment.yaml", None),
        ("4", "Model có SHA256SUMS khớp", lambda: check_models(repo)),
        ("5", "Hash bộ test", lambda: check_tracked(repo, TEST_HASH)),
        ("6", "Tài liệu tiêu chí loại episode", lambda: check_tracked(repo, CRITERIA_DOC)),
        ("7", f"Chưa có tag {TAG}", lambda: check_no_tag(repo)),
    ]
    failed = 0
    for num, title, fn in checks:
        if fn is None:
            n = count_tam(repo)
            msg = "không có file" if n is None else f"{n} dòng chứa TẠM"
            status = "CẢNH BÁO" if (n is None or n > 0) else "ĐẠT"
            print(f"[{status}] {num}. {title}: {msg} (không chặn freeze)")
            continue
        try:
            ok, msg = fn()
        except RuntimeError as e:
            ok, msg = False, f"lỗi git: {e}"
        failed += not ok
        print(f"[{'ĐẠT' if ok else 'KHÔNG'}] {num}. {title}: {msg}")
    print(f"\nSố điều kiện bắt buộc không đạt: {failed}/6")
    return 1 if failed else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
