"""Read-only metadata budget for the local round4 directory. Output only directory totals."""
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path("/home/yue/workspace/opd2511/round4")
TEMP_ENDINGS = (".tmp", ".temp", ".swp", ".swo", ".part", ".pyc", ".pyo", "~")
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@dataclass(frozen=True)
class Entry:
    device: int
    inode: int
    size: int
    temporary: bool


def measure():
    """Only directories are opened. File data and symlink targets are never accessed."""
    groups = {}
    seen = set()

    def visit(fd, group, cached=False):
        with os.scandir(fd) as entries:
            for item in entries:
                info = item.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode):
                    temp = cached or item.name.lower().endswith(TEMP_ENDINGS)
                    key = Entry(info.st_dev, info.st_ino, info.st_size, temp)
                    groups.setdefault(group or ".", Counter())[key] += 1
                elif stat.S_ISDIR(info.st_mode):
                    identity = info.st_dev, info.st_ino
                    if info.st_dev != root.st_dev or identity in seen:
                        raise ValueError("unexpected mount or repeated directory")
                    seen.add(identity)
                    child = os.open(item.name, DIRECTORY_FLAGS, dir_fd=fd)
                    try:
                        bound = os.fstat(child)
                        if (bound.st_dev, bound.st_ino) != identity:
                            raise ValueError("directory changed during scan")
                        target = group or item.name
                        groups.setdefault(target, Counter())
                        visit(child, target, cached or item.name == "__pycache__")
                    finally:
                        os.close(child)

    fd = os.open(ROOT, DIRECTORY_FLAGS)
    try:
        root = os.fstat(fd)
        seen.add((root.st_dev, root.st_ino))
        visit(fd, None)
    finally:
        os.close(fd)
    return groups


def totals(items):
    """Separate known repeated inodes and an upper bound based on size collisions."""
    files = items.total()
    logical = records = kept_records = temporary = temporary_bytes = 0
    unique, retained = {}, set()
    for entry, n in items.items():
        key = (entry.device, entry.inode)
        size = entry.size
        if n <= 0 or size < 0 or unique.setdefault(key, size) != size:
            raise ValueError("inconsistent metadata")
        logical += n * size
        cost = n * (512 + ((size+511)//512)*512)
        records += cost
        if entry.temporary:
            temporary += n
            temporary_bytes += n * size
        else:
            retained.add(key)
            kept_records += cost
    distinct = sum(unique.values())
    sizes = Counter(value for value in unique.values() if value)
    return dict(files=files, logical_bytes=logical, distinct_inodes=len(unique), distinct_inode_bytes=distinct,
                repeated_hardlink_paths=files-len(unique), repeated_hardlink_bytes=logical-distinct,
                same_size_excess_inodes=sum(n-1 for n in sizes.values()),
                same_size_excess_upper_bytes=sum((n-1)*size for size, n in sizes.items()),
                temporary_candidate_paths=temporary, temporary_candidate_bytes=temporary_bytes,
                kept_logical_bytes=logical-temporary_bytes, kept_distinct_inode_bytes=sum(unique[k] for k in retained),
                regular_file_records_512_bytes=records, kept_regular_file_records_512_bytes=kept_records)


def report():
    snapshot = measure()
    if snapshot != measure():
        raise ValueError("directory totals changed between passes")
    overall = Counter()
    for items in snapshot.values():
        overall.update(items)
    return dict(directories={group: totals(items) for group, items in sorted(snapshot.items())},
                total=totals(overall))


def main():
    try:
        result = report()
    except (OSError, ValueError, RecursionError):
        print("Incomplete or changing directory metadata. No budget emitted.", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
