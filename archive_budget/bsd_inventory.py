"""Inventory a pinned QEMU observation without reading the kernel or boot media.

The source workspace contains unrelated projects and build products. For a
standalone export --isolated requires the whole tree to match the inventory.
No path or digest from an unverified manifest is used to open a file.
"""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


@dataclass(frozen=True)
class Capture:
    trace: str
    handoff: str
    result: str
    kernel: str
    efi: str
    status: str
    stop: str
    count: int
    total: int
    manifest: str
    volume: str | None = None


BSD = Capture(
    "build-ci/chain/test-8ptae97v", "build-ci/handoff/run-WMt51Q/0",
    "23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa",
    "413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af",
    "a1d648f146564fa5f4531ab862a184ef4520a093b58954a37398e06b4ff48cdb",
    "QEMU_BSD_INIT_ENTRY", "_bsd_init", 320, 27413732,
    "0c4f7c2d89899dccaca91e2d5df54d2c4e6256397e603be27593a8733306760f",
)
RECOVERY = Capture(
    "build-ci/chain/test-nmw420yp", "build-ci/handoff/run-ck3DYH/0",
    "b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f",
    BSD.kernel,
    "ec849a7c72a284626e8f9a715eb0a207f91debb206dc99f9a8fc07811f657a87",
    "QEMU_BSD_INIT_ENTRY", "_bsd_init", 733, 34398149,
    "30c77a9bbb2fd18e6254d1d8fd673bf51f964ce146fe99c1dbb1c44571efbf60",
    volume="bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7",
)
EFI = "esp/EFI/BOOT/BOOTAA64.EFI"
# Only trace records. New binary families require explicit review before use.
RECORD = re.compile(
    r"[A-Za-z0-9_-]+\.(?:json|txt|ppm|bgrx|png)|"
    r"(?:before|after|bootstrap|boot_args|poc-code|[A-Za-z0-9_-]+-(?:msgbuf|kdebug))\.bin|"
    r"Payload\.h|serial\.log|boot_args\.input|qemu\.adt|virt\.dtb"
)
DIGEST = re.compile(r"[0-9a-f]{64}")
# Existing, excluded siblings of the two handoff inputs in the build workspace.
BUILD_ONLY = {"workspace": stat.S_ISDIR, "Opd2511B22Pkg": stat.S_ISDIR, "build.log": stat.S_ISREG}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sums(members):
    return "".join(f"{members[k]}  {k}\n" for k in sorted(members)).encode("ascii")


def _directory(stack, path, parent=None):
    """Open one component at a time, including ancestors of the supplied root."""
    for part in Path(path).parts:
        parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, parent)
    return parent


def _identity(info):
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "expected a single-link regular file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _member(parent, name, digest, *, size=None):
    def current():
        return _identity(os.stat(name, dir_fd=parent, follow_symlinks=False))

    before = current()
    length = before[2]
    need(length <= 2 * 1024 * 1024 and (size is None or length == size), "member size mismatch")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        need(_identity(os.fstat(fd)) == before, "member changed on open")
        data = stream.read(length + 1)
        need(len(data) == length and sha256(data).hexdigest() == digest, "member digest mismatch")
        need(_identity(os.fstat(fd)) == before == current(), "member changed while reading")
    return data


def _declarations(raw, run):
    """Bind the measurement and the complete list before opening child records."""
    need(sha256(raw).hexdigest() == run.result, "unrecognized result")
    report = json.loads(raw)
    advance = report["advance"]
    strict = report["strict_measurement"]
    need(report["uefi_used"] is True and report["synthetic_fixture"] is False
         and report["fileset"] is True and report["kernel_sha256"] == run.kernel
         and report["efi_sha256"] == run.efi
         and report["efi_image"].endswith("/" + run.handoff + "/" + EFI)
         and report["status"] == advance["status"] == run.status and advance["stop"] == run.stop
         and all(x["physical_handoff"] == "HOLD" for x in (report, advance, strict))
         and report["boot_demonstrated"] is False and advance["boot_demonstrated"] is False
         and strict["scope"] == "ARMVIRT_STRICT_MEASUREMENT_ONLY"
         and strict["user_space_authorized"] is False, "wrong measurement scope")
    if run.volume is None:
        need(not {"root_follow", "startup_trace", "ram_fixture"} & report.keys(),
             "unexpected recovery data")
    else:
        follow = report["root_follow"]
        trust = follow["trust_trace"]
        startup = report["startup_trace"]
        # The common status names the BSD boundary, not the later stop.
        need(report["ram_fixture"]["sha256"] == run.volume
             and follow["physical_handoff"] == "HOLD" and follow["boot_demonstrated"] is False
             and follow["root_mounted"] is True and follow["stop"] == follow["stages"][-1] == "_panic"
             and trust["el0_observed"] is False and trust["guest_memory_modified_by_observer"] is False
             and trust["counts"] == {"mac": 1, "query": 3}
             and startup["device_tree_changed"] is False and startup["supplied_cache"] is False
             and len(startup["stops"]) == 17, "wrong recovery measurement scope")
    children = report["files"]
    need(len(children) + 3 == run.count and "result.json" not in children
         and all(RECORD.fullmatch(name) and DIGEST.fullmatch(digest)
                 for name, digest in children.items()), "unexpected record declaration")
    marker = str(int(report["nonce"], 16)).encode("ascii")
    members = {run.trace + "/" + name: digest for name, digest in children.items()}
    members[run.trace + "/result.json"] = run.result
    members[run.handoff + "/" + EFI] = run.efi
    members[run.handoff + "/nonce"] = sha256(marker).hexdigest()
    need(len(members) == run.count and sha256(sums(members)).hexdigest() == run.manifest,
         "unexpected manifest")
    return members, marker


def checked_delta(root, *, isolated=False, run=BSD):
    """Hash every selected file. Return nothing until all inventory checks pass."""
    with ExitStack() as stack:
        base = _directory(stack, Path(root).absolute())
        folders = {".": base}

        def folder(path):
            key = str(path)
            if key not in folders:
                folders[key] = _directory(stack, path.name, folder(path.parent))
            return folders[key]

        raw = _member(folder(Path(run.trace)), "result.json", run.result)
        members, marker = _declarations(raw, run)
        expected = {}
        for path in members:
            child = Path(path)
            for parent in child.parents:
                expected.setdefault(str(parent), set()).add(child.name)
                child = parent

        for directory in expected:
            folder(Path(directory))

        def inventory():
            for directory, names in expected.items():
                fd = folders[directory]
                if directory != ".":
                    path = Path(directory)
                    info = os.stat(path.name, dir_fd=folder(path.parent), follow_symlinks=False)
                    need(os.path.samestat(info, os.fstat(fd)), "record directory changed")
                if not isolated and directory in (".", "build-ci", "build-ci/chain", "build-ci/handoff"):
                    continue
                actual = set(os.listdir(fd))
                if directory == run.handoff and not isolated:
                    for name in actual & BUILD_ONLY.keys():
                        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        need(BUILD_ONLY[name](meta.st_mode), "unexpected build sibling type")
                        actual.remove(name)
                need(names == actual, "unexpected directory inventory")

        inventory()
        total = 0
        for path, digest in members.items():
            rel = Path(path)
            expected_size = len(marker) if rel.name == "nonce" else None
            data = _member(folders[str(rel.parent)], rel.name, digest, size=expected_size)
            if rel.name == "nonce":
                need(data == marker, "wrong public marker")
            total += len(data)
        inventory()
        need(total == run.total, "total bytes mismatch")
        return members


def check_manifest(path, members):
    """Compare exact bytes including order, path separators, and final newline."""
    path = Path(path).absolute()
    expected = sums(members)
    with ExitStack() as stack:
        parent = _directory(stack, path.parent)
        data = _member(parent, path.name, sha256(expected).hexdigest(), size=len(expected))
        need(data == expected, "manifest mismatch")


def main(argv=None, *, run=BSD):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path, help="workspace or restored directory containing build-ci")
    cli.add_argument("--recovery", action="store_true", help="select independent test-nmw420yp")
    cli.add_argument("--isolated", action="store_true", help="require only the selected export, no other files")
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--delta-sums", action="store_true", help="emit verified SHA256SUMS bytes")
    mode.add_argument("--check", type=Path, metavar="MANIFEST", help="verify previously generated list")
    opt = cli.parse_args(argv)
    if opt.recovery:
        run = RECOVERY
    try:
        members = checked_delta(opt.root, isolated=opt.isolated, run=run)
        if opt.delta_sums:
            sys.stdout.buffer.write(sums(members))
        else:
            check_manifest(opt.check, members)
            print(f"{run.count} files, {run.total} bytes, SHA-256 {run.manifest}")
    except (ValueError, OSError) as exc:
        # Never expose a machine-local path or the name of an unexpected file.
        reason = str(exc) if isinstance(exc, ValueError) else "missing or inaccessible input"
        cli.exit(1, f"Inventory refused. {reason}\n")


if __name__ == "__main__":
    main()
