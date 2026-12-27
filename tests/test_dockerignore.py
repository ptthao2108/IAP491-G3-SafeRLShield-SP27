""".dockerignore: build context không được mang kết quả đo, git, thư mục cục bộ và bộ test held-out vào image build."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _entries():
    with open(os.path.join(ROOT, ".dockerignore"), encoding="utf-8") as f:
        return {l.strip().rstrip("/") for l in f if l.strip() and not l.startswith("#")}


def test_private_and_bulky_local_directories_stay_out_of_the_build_context():
    assert {".git", ".claude", "test_private", "results", "logs"} <= _entries()


def test_files_the_dockerfiles_copy_are_not_ignored():
    copied = []
    for name in os.listdir(ROOT):
        if name.startswith("Dockerfile"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                copied += [l.split()[1] for l in f if l.startswith(("COPY", "ADD"))]
    assert copied, "không tìm thấy lệnh COPY nào: test này không còn kiểm gì"
    ignored = _entries()
    for src in copied:
        parts = src.strip("./").split("/")
        assert not any("/".join(parts[:i + 1]) in ignored for i in range(len(parts))), src
