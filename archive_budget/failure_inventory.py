"""Preserve one incomplete recovery observation as a failure, never as a replay.

failure.json contains no member hashes. The separately committed list was
taken from the retained original directory after the interrupted acquisition.
"""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

from archive_budget import bsd_inventory as bsd
from archive_budget.bsd_inventory import need

TRACE = "build-ci/chain/test-vh31_rc_"
HEADER = "failure.json"
FAILURE = "afc058fad71190b0b99bc33aa0b5b16036cb600a40fd265dcb61dfc8eb5731cb"
REASON = "PID 1 panic: unexpected panic site"
COUNT = 686
TOTAL = 33395770
INDEX = Path(__file__).absolute().with_name("vh31_rc_.sha256")
INDEX_BYTES = 82311
INDEX_SHA256 = "964f1871d6355ecac24ac5501f6b1ac42b346c6f0df210fe750c323647036d86"


def declarations():
    """Read only a pinned, flat inventory from the trusted Git checkout."""
    with ExitStack() as stack:
        directory = bsd._directory(stack, INDEX.parent)
        raw = bsd._member(directory, INDEX.name, INDEX_SHA256, size=INDEX_BYTES)
    members = {}
    for line in raw.decode("ascii").splitlines():
        digest, sep, path = line.partition("  ")
        prefix, _, name = path.rpartition("/")
        need(sep and bsd.DIGEST.fullmatch(digest) and prefix == TRACE
             and bsd.RECORD.fullmatch(name) and name != "result.json"
             and path not in members, "invalid failure inventory row")
        members[path] = digest
    need(len(members) == COUNT and members.get(TRACE + "/" + HEADER) == FAILURE
         and not {bsd.RECOVERY.kernel, bsd.RECOVERY.volume} & set(members.values())
         and bsd.sums(members) == raw, "invalid failure inventory")
    return members


def check_scope(raw):
    need(sha256(raw).hexdigest() == FAILURE, "unknown failure record")
    header = json.loads(raw)
    need(header["status"] == "HOLD" and header["reason"] == REASON
         and header["physical_handoff"] == "HOLD" and header["boot_demonstrated"] is False
         and header["uefi_used"] is True and header["kernel_sha256"] == bsd.RECOVERY.kernel
         and header["ram_fixture"]["sha256"] == bsd.RECOVERY.volume
         and header["advance"]["status"] == "QEMU_BSD_INIT_ENTRY"
         and header["advance"]["stop"] == "_bsd_init"
         and not {"files", "root_follow", "strict_measurement"} & header.keys(),
         "failure scope changed")


def checked_failure(root, *, isolated=False):
    members = declarations()
    expected = {Path(key).name for key in members}
    with ExitStack() as stack:
        directory = bsd._directory(stack, Path(root).absolute())
        for part in TRACE.split("/"):
            if isolated:
                need(set(os.listdir(directory)) == {part}, "extra entries in failure export")
            directory = bsd._directory(stack, part, directory)
        need(set(os.listdir(directory)) == expected, "failure directory changed")
        raw = bsd._member(directory, HEADER, FAILURE)
        check_scope(raw)
        total = len(raw)
        for path, digest in members.items():
            name = Path(path).name
            if name != HEADER:
                total += len(bsd._member(directory, name, digest))
        need(total == TOTAL and set(os.listdir(directory)) == expected, "failure inventory changed")
    return members


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path, help="workspace or restored directory containing build-ci")
    cli.add_argument("--isolated", action="store_true", help="require only this failure tree")
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--failure-sums", action="store_true", help="emit canonical failure-only checksums")
    mode.add_argument("--check", action="store_true", help="check against the repository's pinned list")
    opt = cli.parse_args(argv)
    try:
        members = checked_failure(opt.root, isolated=opt.isolated)
        if opt.failure_sums:
            sys.stdout.buffer.write(bsd.sums(members))
        else:
            print(json.dumps(dict(capture=TRACE, status="HOLD", reason=REASON, replayable=False,
                                  physical_handoff="HOLD", boot_demonstrated=False, records=COUNT,
                                  bytes=TOTAL, manifest_sha256=INDEX_SHA256), indent=2))
    except (ValueError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "missing or inaccessible input"
        cli.exit(1, f"Failure inventory refused. {reason}\n")


if __name__ == "__main__":
    main()
