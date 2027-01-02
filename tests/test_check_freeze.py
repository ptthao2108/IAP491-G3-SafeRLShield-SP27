"""Kiểm scripts/check_freeze.py trên repo git TẠM (tmp_path), không dùng repo thật.

Dựng một repo đạt mọi điều kiện bắt buộc, rồi phá từng điều kiện một và kiểm mã thoát và dòng KHÔNG tương ứng.
"""
import hashlib
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="cần git")

spec = importlib.util.spec_from_file_location("check_freeze", ROOT / "scripts" / "check_freeze.py")
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _write(repo, rel, data):
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q")
    _git(r, "config", "user.email", "test@example.invalid")
    _git(r, "config", "user.name", "test")
    _git(r, "config", "core.autocrlf", "false")
    model = b"model-bytes"
    _write(r, "models/m1/model.zip", model)
    _write(r, "models/m1/SHA256SUMS", f"{hashlib.sha256(model).hexdigest()}  model.zip\n")
    _write(r, "config/experiment.yaml", "# trạng thái: CHỐT, TẠM\na: 1   # TẠM\nb: 2\n")
    _write(r, "config/policy.yaml", "x: 1\n")
    _write(r, "scenarios/test.sha256", "0" * 64 + "  test_private/a.yaml\n")
    _write(r, "docs/tieu-chi-loai-episode.md", "# tiêu chí\n")
    _write(r, "shield/a.py", "A = 1\n")
    _write(r, "sim/env.py", "E = 1\n")
    _write(r, "scripts/analyze_rq1.py", "R = 1\n")
    _write(r, "scripts/train_ppo.py", "T = 1\n")
    _write(r, "Dockerfile.web", "FROM scratch\n")
    _write(r, "docs/ghi_chu.md", "g\n")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "nền")
    return r


def _run(repo, capsys):
    code = cf.main(["--repo", str(repo)])
    return code, capsys.readouterr().out


def test_moi_dieu_kien_dat_thi_thoat_0(repo, capsys):
    code, out = _run(repo, capsys)
    assert code == 0, out
    assert "[KHÔNG]" not in out and "Số điều kiện bắt buộc không đạt: 0/6" in out
    assert "[CẢNH BÁO] 3." in out and "2 dòng chứa TẠM" in out      # cảnh báo nhưng không chặn


def test_thay_doi_chua_commit_o_thu_muc_dong_bang(repo, capsys):
    _write(repo, "shield/a.py", "A = 2\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 1." in out and "shield/a.py" in out


def test_file_moi_chua_theo_doi_trong_thu_muc_dong_bang_bi_bao(repo, capsys):
    _write(repo, "shield/moi.py", "pass\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 1." in out
    assert "?? shield/moi.py" in out and "1 file chưa theo dõi" in out
    assert "Số điều kiện bắt buộc không đạt: 1/6" in out


def test_file_chua_theo_doi_trong_thu_muc_con_moi_bao_tung_file(repo, capsys):
    _write(repo, "checker/con/a.py", "pass\n")
    _write(repo, "checker/con/b.py", "pass\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "checker/con/a.py" in out and "checker/con/b.py" in out and "2 file chưa theo dõi" in out


def test_vua_sua_vua_them_file_dem_rieng(repo, capsys):
    _write(repo, "shield/a.py", "A = 2\n")
    _write(repo, "config/moi.yaml", "c: 3\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "1 thay đổi chưa commit, 1 file chưa theo dõi" in out


def test_file_chua_theo_doi_ngoai_thu_muc_dong_bang_khong_tinh(repo, capsys):
    _write(repo, "docs/nhap.md", "nháp\n")
    _write(repo, "ghi_chu.txt", "x\n")
    code, out = _run(repo, capsys)
    assert code == 0 and "[ĐẠT] 1." in out


def test_file_bi_gitignore_khong_tinh(repo, capsys):
    _write(repo, ".gitignore", "__pycache__/\n*.pyc\n")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-q", "-m", "gitignore")
    _write(repo, "shield/__pycache__/a.cpython-313.pyc", b"\x00")
    code, out = _run(repo, capsys)
    assert code == 0 and "[ĐẠT] 1." in out


def test_sua_script_phan_tich_chua_commit_khong_bi_bao(repo, capsys):
    _write(repo, "scripts/analyze_rq1.py", "R = 2\n")
    _write(repo, "scripts/threshold_moi.py", "pass\n")        # script phân tích mới, chưa theo dõi
    code, out = _run(repo, capsys)
    assert code == 0 and "[ĐẠT] 1." in out


def test_sua_script_train_chua_commit_bi_bao(repo, capsys):
    _write(repo, "scripts/train_ppo.py", "T = 2\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 1." in out and "scripts/train_ppo.py" in out


def test_file_moi_chua_theo_doi_trong_sim_bi_bao(repo, capsys):
    _write(repo, "sim/moi.py", "pass\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 1." in out and "?? sim/moi.py" in out


def test_sua_dockerfile_chua_commit_bi_bao(repo, capsys):
    _write(repo, "Dockerfile.web", "FROM scratch\nRUN true\n")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 1." in out and "Dockerfile.web" in out


def test_sua_docs_khong_bi_bao(repo, capsys):
    _write(repo, "docs/ghi_chu.md", "đã sửa\n")
    code, out = _run(repo, capsys)
    assert code == 0 and "[ĐẠT] 1." in out


def test_file_le_khong_ton_tai_khong_gay_loi_git(repo, capsys):
    # docker-compose.yml, docker-compose.desktop.yml không có trong repo tạm: pathspec vắng mặt không làm git báo lỗi
    code, out = _run(repo, capsys)
    assert code == 0 and "lỗi git" not in out


def test_config_khong_duoc_theo_doi(repo, capsys):
    _git(repo, "rm", "-q", "--cached", "config/policy.yaml")
    _git(repo, "commit", "-q", "-m", "bỏ policy")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 2." in out and "config/policy.yaml" in out


def test_hash_model_lech(repo, capsys):
    _write(repo, "models/m1/model.zip", b"khac")
    _git(repo, "commit", "-qam", "đổi model")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 4." in out and "models/m1/model.zip: lệch" in out


def test_khong_co_model(repo, capsys):
    _git(repo, "rm", "-rq", "models")
    _git(repo, "commit", "-q", "-m", "bỏ model")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 4." in out and "không có models/*/SHA256SUMS" in out


def test_thieu_hash_bo_test_va_tai_lieu(repo, capsys):
    _git(repo, "rm", "-q", "scenarios/test.sha256", "docs/tieu-chi-loai-episode.md")
    _git(repo, "commit", "-q", "-m", "bỏ")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 5." in out and "[KHÔNG] 6." in out
    assert "Số điều kiện bắt buộc không đạt: 2/6" in out


def test_da_co_tag_freeze_v1(repo, capsys):
    _git(repo, "tag", "freeze-v1")
    code, out = _run(repo, capsys)
    assert code == 1 and "[KHÔNG] 7." in out


def test_script_chi_doc_khong_tao_tag_khong_doi_file(repo, capsys):
    before = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True).stdout
    _run(repo, capsys)
    after = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True).stdout
    tags = subprocess.run(["git", "-C", str(repo), "tag", "-l"], capture_output=True, text=True).stdout
    assert before == after and tags == ""


def test_script_khong_goi_docker_nft():
    src = (ROOT / "scripts" / "check_freeze.py").read_text(encoding="utf-8")
    for bad in ('"docker"', "'docker'", '"nft"', "'nft'", '"push"', '"tag", "-a"', '"commit"'):
        assert bad not in src
