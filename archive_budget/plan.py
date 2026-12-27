"""Propose a local incremental file list, using old .paths and lstat only."""
import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

from .__main__ import DIRECTORY_FLAGS, TEMP_ENDINGS

WORK = Path("/home/yue/workspace/opd2511")
LOGS = Path("/mnt/e/OPD2511/evidence/checkpoint-20261227-2130/logs")
COUNTS = {"board-cpu": 15, "controls": 8, "integrated": 9, "loader-abi": 2,
          "optical": 9, "prior-traces": 141, "root-cache": 7, "virtual-root": 13}
PARENT = "m1-work/entry-integration"
FIRST = PARENT + "/run-vGojFqqA"
SECOND = PARENT + "/run-W7Phipb9"
PE = "workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/"
VM = "vm-ywmdxtsu"
# chain.entry_poc.locate resolves DarwinEnter against this precise OUTPUT link map.
LINK_MAP = PE + "Opd2511B22Pkg/Application/Qemu/OUTPUT/QemuEntryLogger.map"
TRACE = "build-ci/chain/test-6_b7wuta"
M3 = "build-ci/handoff/run-W3ZPE8/0"
ESP = M3 + "/esp/EFI/BOOT"
M3_APP = M3 + "/Opd2511B22Pkg/Application"
M3_OUT = M3 + "/" + PE + "Opd2511B22Pkg/Application/Qemu/OUTPUT"
TRUST = "trust-evidence-26C5035r.tar.gz"
AUX = {
    "round4/main": {
        "pid1-replay.log", "pid1-tc-kbt0WtqN.log", "root-path.json", "trust-inputs.json",
        "armvirt-tXJQ7EIX.log", "guard-lTH3Mm36.log", "guarded-latest.json",
        "guarded-replay.json", "reproduce-bFKBWOzl.log", "transport-replay.json",
    },
    "round4/a06": {TRUST, TRUST + ".sha256", "review.json", "inspect_recovery.json", "tests.log"},
    "round4/a07": {"closure-v1.json", "review-full.json", "review-next.json",
                   "gpt-history.json", "gpt-history2.json", "gpt-tests.log", "test.log"},
    "round4/a08": {"identity.json", "identity-controls.json", "identity-volume-controls.json",
                   "run_identity.py", "observer.json", "observer-nonidentity.json", "entry-profile.json",
                   "reason-controls.json", "historical.json", "replayed-historical.json",
                   "restore-entry-geometry.log"},
    ESP: {"BOOTAA64.EFI"},
    M3: {"nonce"},
    M3_APP: {"Entry.S"},
    M3_OUT: {"QemuRamWitness.map"},
}
RUN = {"Board.i", "Qemu.i", "Board.pe.json", "Qemu.pe.json", "build.log", "ids.json",
       "input.json", PE + "BoardEntryLogger.efi", PE + "QemuEntryLogger.efi"}
# Relative *names* only. These baselines catch a missing trace replaced by an unrelated file.
NAMES = {
    FIRST: "011ee39f3511e13f39e5f241843c1b8d7f493b388cec00bccc2ef356e2c458bc",
    SECOND: "accb4b63075be6029e55a1a7d009532153b20d69fae9d8af6a60dc8b1c874d9a",
    TRACE: "a588928a6313dcb56394a2d20936d9d66bb81dbcfa3cd810c234e97661238449",
}
ROOTS = (*NAMES, *AUX)
SAFE = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.,+=-]*")
TEMP = {".git", ".cache", ".pytest_cache", "__pycache__", "cache", "tmp", "temp"}
DENY = {"private", "credentials", "rescue", "secrets", "nonce"}
SUFFIXES = (".key", ".pem", ".pfx", ".p12", ".dmg", ".ipsw", ".apfs", ".img", ".qcow2")


@contextmanager
def directory(root, path):
    """Open every relative component with O_NOFOLLOW, including intermediate parents."""
    fd = os.dup(root)
    try:
        for name in path.parts:
            if name in ("", ".", "..", "/"):
                raise ValueError("non-relative path")
            child = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def parse(lines):
    for raw in lines:
        value = raw.removesuffix("\n").removesuffix("\r")
        if not all(SAFE.fullmatch(name) for name in value.split("/")):
            raise ValueError("malformed checkpoint path")
        yield value


def history(logs):
    expected = {name + ".paths" for name in COUNTS}
    if expected != {name for name in os.listdir(logs) if name.endswith(".paths")}:
        raise ValueError("unexpected set of .paths files")
    groups = defaultdict(list)
    for group, count in COUNTS.items():
        name = group + ".paths"
        before = os.stat(name, dir_fd=logs, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 65536 or before.st_nlink != 1:
            raise ValueError("unsafe .paths input")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=logs)
        with os.fdopen(fd, "rb") as stream:
            if not os.path.samestat(before, os.fstat(fd)):
                raise ValueError("changed .paths input")
            raw = stream.read(65537)
        if len(raw) != before.st_size:
            raise ValueError("changed .paths input length")
        paths = list(parse(raw.decode("ascii").splitlines(keepends=True)))
        if len(paths) != count:
            raise ValueError("unexpected .paths record count")
        for value in paths:
            groups[value].append(group)
    return dict(groups)


def parents(path, old):
    return [str(p) for p in PurePosixPath(path).parents if str(p) in old]


def prior(work, groups):
    entries = {}
    nested = {}
    for name in groups:
        path = PurePosixPath(name)
        if ancestors := parents(name, groups):
            nested[name] = ancestors
        try:
            with directory(work, path.parent) as fd:
                mode = os.stat(path.name, dir_fd=fd, follow_symlinks=False).st_mode
        except (NotADirectoryError, FileNotFoundError):
            kind = "missing_or_linked_parent"
        else:
            kind = ("directory" if stat.S_ISDIR(mode) else
                    "regular" if stat.S_ISREG(mode) else "link_or_special")
        entries[name] = dict(groups=groups[name], current=kind)
    kinds = Counter(e["current"] for e in entries.values())
    return dict(records=sum(map(len, groups.values())), distinct=len(groups), status=dict(kinds), entries=entries,
                repeated={n: g for n, g in groups.items() if len(g) > 1}, nested=nested,
                chain_roots=sum(n.startswith("build-ci/chain/test-") for n in groups))


def classify(root, path, info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return "link_or_special"
    parts = path.split("/")
    lower = {name.lower() for name in parts}
    if lower & TEMP or path.lower().endswith(TEMP_ENDINGS):
        return "cache_or_temporary"
    # One synthetic guest marker is already public in the pinned result.json.
    # Verify its exact bytes with m3_replay before using the proposed list.
    if root == M3 and path == "nonce" and info.st_size == 20:
        return "keep"
    if lower & DENY or path.lower().endswith(SUFFIXES) or not all(map(SAFE.fullmatch, parts)):
        return "restricted_or_unrecognized"
    if root in AUX:
        return "keep" if path in AUX[root] else "out_of_scope"
    if root in (FIRST, SECOND):
        if path in RUN or path == "tools/audit_stack.py" or parts[0] in ("Opd2511B22Pkg", "host-tests"):
            return "keep"
        if root == FIRST and (parts[0] == VM or path == LINK_MAP):
            return "keep"
        return "build_intermediate" if parts[0] == "workspace" else "out_of_scope"
    if root == TRACE and len(parts) == 1 and path.endswith((
            ".txt", ".json", ".bin", ".bgrx", ".ppm", ".png", ".adt", ".dtb", ".input", ".h", ".log")):
        return "keep"
    return "out_of_scope"


def names_digest(files):
    return sha256("".join(name + "\n" for name in sorted(files)).encode("ascii")).hexdigest()


def check_paths(root, files, groups):
    # The frozen list named a shared parent, never the two explicitly approved new run roots.
    allowed = [PARENT] if root in (FIRST, SECOND) else []
    if root in groups or parents(root, groups) != allowed:
        raise ValueError("unexpected historical overlap")
    if any(path.startswith(root + "/") for path in groups):
        raise ValueError("historical child beneath new root")
    if root in NAMES:
        if names_digest(files) != NAMES[root]:
            raise ValueError("changed file names in frozen selection")
    elif files.keys() != AUX[root]:
        raise ValueError("missing mandatory regular file")


def scan(work, root, groups):
    files = {}
    skipped = Counter()
    skipped_bytes = Counter()
    device = os.fstat(work).st_dev

    def walk(fd, prefix=""):
        if os.fstat(fd).st_dev != device:
            raise ValueError("unexpected filesystem boundary")
        with os.scandir(fd) as it:
            for entry in it:
                path = prefix + entry.name
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if (root in AUX or root == TRACE or entry.name.lower() in DENY | TEMP
                            or not SAFE.fullmatch(entry.name)):
                        skipped["pruned_directory"] += 1
                        continue
                    with directory(fd, PurePosixPath(entry.name)) as sub:
                        if not os.path.samestat(info, os.fstat(sub)):
                            raise ValueError("changed directory")
                        walk(sub, path + "/")
                    continue
                reason = classify(root, path, info)
                if reason == "keep":
                    if info.st_dev != device:
                        raise ValueError("unexpected file device")
                    files[path] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                else:
                    skipped[reason] += 1
                    if stat.S_ISREG(info.st_mode):
                        skipped_bytes[reason] += info.st_size

    with directory(work, PurePosixPath(root)) as fd:
        walk(fd)
    check_paths(root, files, groups)
    totals = dict(files=len(files), bytes=sum(meta[2] for meta in files.values()),
                  prior_roots=parents(root, groups), skipped=dict(skipped), skipped_bytes=dict(skipped_bytes))
    return totals, {root + "/" + name: meta for name, meta in files.items()}


def snapshot():
    base = os.open("/", DIRECTORY_FLAGS)
    try:
        with directory(base, LOGS.relative_to("/")) as fd:
            groups = history(fd)
        result, files = {}, {}
        with directory(base, WORK.relative_to("/")) as work:
            old = prior(work, groups)
            for root in ROOTS:
                result[root], selected = scan(work, root, groups)
                if files.keys() & selected.keys():
                    raise ValueError("duplicate proposed path")
                files.update(selected)
        if len({meta[:2] for meta in files.values()}) != len(files):
            raise ValueError("unexpected repeated file identity")
        return groups, old, result, files
    finally:
        os.close(base)


def plan(include_history=False):
    first = snapshot()
    if first != snapshot():
        raise ValueError("unstable path selection between passes")
    _, old, result, files = first
    if not include_history:
        old.pop("entries")
    return dict(historical=old, proposed=result, files=len(files), names_sha256=names_digest(files),
                bytes=sum(meta[2] for meta in files.values())), sorted(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--paths", action="store_true", help="print proposed regular file paths only")
    mode.add_argument("--history", action="store_true", help="include old path group and metadata status")
    args = parser.parse_args()
    try:
        report, paths = plan(args.history)
    except (OSError, ValueError, RecursionError) as err:
        print(f"Plan unavailable ({type(err).__name__}). Check frozen lists and selected roots.", file=sys.stderr)
        return 1
    print("\n".join(paths) if args.paths else json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
