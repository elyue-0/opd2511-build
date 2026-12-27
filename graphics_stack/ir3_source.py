#!/usr/bin/env python3
"""Check the complete Mesa tree against the NativeMetal pin before local builds."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile

from locks import PINS, require, sha, verified

COMMIT = PINS["Mesa"]["commit"]
TREE = PINS["Mesa"]["tree"]


def git_object(kind, data):
    # Git object identity only. The pin comes from the independent project manifest.
    return hashlib.sha1(kind + b" %d\0" % len(data) + data).digest()


def git_tree(path, stats):
    entries = []
    for p in path.iterdir():
        name = os.fsencode(p.name)
        mode = p.lstat().st_mode
        require(name != b".git", "unexpected repository metadata")
        if stat.S_ISDIR(mode):
            entries.append((name + b"/", b"40000", name, git_tree(p, stats)))
        else:
            require(stat.S_ISREG(mode) or stat.S_ISLNK(mode), "unexpected source type")
            symlink = stat.S_ISLNK(mode)
            data = os.fsencode(os.readlink(p)) if symlink else p.read_bytes()
            flag = b"120000" if symlink else (b"100755" if mode & stat.S_IXUSR else b"100644")
            entries.append((name, flag, name, git_object(b"blob", data)))
            stats["files"] += 1
            stats["bytes"] += len(data)
    return git_object(b"tree", b"".join(flag + b" " + name + b"\0" + oid
                                       for _, flag, name, oid in sorted(entries)))


def check(path):
    stats = {"files": 0, "bytes": 0, "commit": COMMIT}
    oid = git_tree(path, stats).hex()
    require(oid == TREE, f"unexpected Mesa tree {oid}, expected {TREE}")
    for rel, digest in PINS["Mesa"]["sha256"].items():
        verified(path / rel, digest)
    stats["tree"] = oid
    stats["version"] = (path / "VERSION").read_text().strip()
    return stats


def canonical_csv(src):
    # This tree's .gitattributes exports CSV with CRLF. Git stores the LF form.
    require(b"*.csv eol=crlf" in (src / ".gitattributes").read_bytes().splitlines(),
            "unexpected CSV export policy")
    count = 0
    for path in src.rglob("*.csv"):
        require(path.is_file() and not path.is_symlink(), "unexpected CSV source")
        data = path.read_bytes()
        if b"\r\n" in data:
            path.write_bytes(data.replace(b"\r\n", b"\n"))
            count += 1
    return count


def prepare(archive, dest):
    """Extract only inside a private staging area, then publish a verified source input."""
    require(not dest.exists(), "source destination already exists")
    root = "mesa-mirror-" + COMMIT
    with tempfile.TemporaryDirectory(prefix="mesa-stage-", dir=dest.parent) as work:
        with tarfile.open(archive, "r:gz") as tar:
            metadata = tar.next()
            require(metadata.name == root and metadata.pax_headers.get("comment") == COMMIT, "archive source")
            tar.extractall(work, filter="data")
        src = Path(work) / root
        require(src.is_dir() and not src.is_symlink() and list(Path(work).iterdir()) == [src], "archive roots")
        normalized = canonical_csv(src)
        stats = check(src)
        stats["csv_line_endings_restored"] = normalized
        stats["archive_sha256"] = sha(archive.read_bytes())
        src.rename(dest)
        return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--archive", type=Path, help="one local GitHub source archive, for cold creation only")
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive, args.source) if args.archive else check(args.source), sort_keys=True))
