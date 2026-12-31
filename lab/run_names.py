"""Đặt tên cho một lượt đo sao cho kết quả cũ không bao giờ bị ghi đè: trùng tên thì thêm _v2, _v3."""
import os
from typing import Callable, Sequence

# file mang tên lượt đo: trong out_dir, và trong thư mục Locust dùng chung cho mọi out_dir
EPISODE_FILES = ("episode_{tag}.csv", "summary_{tag}.json", "decisions_{tag}.jsonl", "snapshots_{tag}.jsonl.gz")
LOCUST_FILES = ("{tag}_{host}_requests.log", "{tag}_{host}_stats.csv")


def next_free(name: str, taken: Callable[[str], bool]) -> str:
    """name, name_v2, name_v3...: tên đầu tiên chưa dùng."""
    candidate, version = name, 1
    while taken(candidate):
        version += 1
        candidate = f"{name}_v{version}"
    return candidate


def episode_taken(tag: str, out_dir: str, locust_dir: str, hosts: Sequence[str]) -> bool:
    paths = [os.path.join(out_dir, f.format(tag=tag)) for f in EPISODE_FILES]
    # log Locust nằm ở thư mục dùng chung, bản chép nằm ở out_dir
    paths += [os.path.join(d, f.format(tag=tag, host=h)) for d in (locust_dir, out_dir) for f in LOCUST_FILES for h in hosts]
    return any(os.path.exists(p) for p in paths)
