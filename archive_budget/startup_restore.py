"""Recover the local dependencies of two sealed M3 traces, without launching a guest.

Use --delta-sums on the source to inventory the four new pinned source files.
Use --restore on a private export with those four files and the 720-file delta
already present. Use --verify in a trusted restored checkout for offline replay.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

from archive_budget import m3_replay as m3
from archive_budget.m3_replay import need
from offline.apfs_fixture import packages

XNU = "m1-work/check-devices/xnu/"
EXTRA = {
    XNU + "pexpert/pexpert/device_tree.h": "4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c",
    XNU + "osfmk/mach/kern_return.h": "2d4b89f7cf91cf7bffafe457cdba8884c3f2e5596a9ef7d5e4a9ea4b239558d8",
    XNU + "bsd/kern/kern_trustcache.c": "999e056b1091a7193c4c4bc1174e055d9c7df978bc6381d35a1b39582f0924ce",
    "b33-xnu-work/source-cache/xnu-trustcache/EXTERNAL_HEADERS/TrustCache/Types.h":
        "68f179189fb0f5e37f6898c8a0daa80e44b4a05c5a7834e4ae68e05f1ef99c4a",
}
COMPANION = "m1-work/restore-inputs-jMztvhRm/141-22079-021.dmg.trustcache"
DEBS = {f"m1-work/apfs-apt-noble-20240425/{name}_{version}_amd64.deb": digest
        for name, (version, digest) in packages.PACKAGES.items()}
CHECK = "build-ci/adt/out/host/check"
REFERENCE = "build-ci/adt/out/unixnu-root"
COMMON = {name: digest for name, digest in m3.PINS.items() if name in m3.STARTUP_PINS}
COMMON.update(DEBS)
COMMON[COMPANION] = "a4f40c7897ae30aefdcce74a0444bd27918dbe79eea0c5e244ce7c46d22634f0"
GROUPS = {
    "board-cpu": ("57ae735d5a85ec9351e7ddad13ea7fba1a8cddb2b313f757399fa850bf2a5417",
                  [k for k in COMMON if k.startswith(m3.UNI + "/")]),
    "integrated": ("874c87da170bca950cc59da5ff36e9b6a1a8d33da8d4011f526694aa8730ae31", [m3.FW]),
    "prior-traces": ("91c8fbab1f94fccfa106064b1b9e1bff7cdeeef9f09979de7fac0937b880c008", [CHECK]),
    "root-cache": ("dbd9beabb87eef74cb089e27d73698107d0b45540df2a7273434c80141fea601",
                   [k for k in COMMON if k.startswith(m3.PRELINK + "/")]),
    "virtual-root": ("5441c7b8b2c04cb62b8997a40031ce6d92eb9e330ec66e22aa7daa89acb7757d",
                     [m3.VOLUME, COMPANION, *DEBS]),
}
VM_ROOT = "1405b05920f090f4fc303962a484462180dd8b2ddb443014b231ac7c936dbe7e"
OLD_SUMS = "238fb629392687e10db82691146515e340998234b9f98e5a7ec2d1154dff8cb9"
NEW_SUMS = "ce0765eab046256b08fef509e6c80cc8e11ff1df7307ffce5dffbe55cb1c579d"
REPLAYS = {
    "trust_inputs.startup": "57e82ec5c96cee4dd3bde0907d0772a112ae9263ba39660d065585d7c0124027",
    "pid1_trace.trace_pair": "1f908429ed22212e3c727b34419f1acede671da9d728d4ef54337e7ee8e100b0",
}


def sums(members):
    return "".join(f"{members[k]}  {k}\n" for k in sorted(members)).encode("ascii")


def check_new(root):
    for name, expected in EXTRA.items():
        m3.pinned(root, name, expected)
    _, delta = m3.checked_delta(root, startup=True)
    need(sha256(sums(delta)).hexdigest() == NEW_SUMS, "startup inventory mismatch")
    return delta


def target(root, name):
    """Create only directories under a private, canonical root. Never follow a link."""
    parts = Path(name).parts
    need(parts and not Path(name).is_absolute() and ".." not in parts, "invalid member name")
    parent = root
    for part in parts[:-1]:
        parent = parent / part
        parent.mkdir(mode=0o700, exist_ok=True)
        need(stat.S_ISDIR(parent.lstat().st_mode), "non-directory in recovery path")
    return parent / parts[-1]


def extract(root, archive, members):
    """The outer archive and the exact selected regular files have independent pins."""
    remaining = set(members)
    with tarfile.open(archive, "r:gz") as bundle:
        for item in bundle:
            name = item.name
            if name not in members:
                continue
            need(name in remaining and item.isfile() and not item.issparse(), "duplicate or linked member")
            remaining.remove(name)
            path = target(root, name)
            if path.exists():
                m3.pinned(root, name, members[name])
                continue
            digest = sha256()
            with bundle.extractfile(item) as src, tempfile.NamedTemporaryFile(dir=path.parent) as dst:
                while block := src.read(1 << 20):
                    need(dst.write(block) == len(block), "short archive write")
                    digest.update(block)
                need(dst.tell() == item.size and digest.hexdigest() == members[name], "member drift " + name)
                # Do not transfer arbitrary archive modes, owners or special bits.
                os.fchmod(dst.fileno(), 0o700 if name == CHECK else 0o400 if name == m3.VOLUME else 0o600)
                dst.flush()
                # Publish a complete file only. link refuses an existing destination,
                # then closing the temporary name leaves a single ordinary file.
                os.link(dst.name, path)
    need(not remaining, "missing archive members " + str(sorted(remaining)))


def restore(root, old, prior):
    check_new(root)
    previous = m3.pinned(prior, "logs/vm-root.sha256", OLD_SUMS).read_bytes()
    need(sha256(previous).hexdigest() == OLD_SUMS, "changed old inventory")
    members = {line[66:]: line[:64] for line in previous.decode("ascii").splitlines()}
    need(len(members) == 673 and sums(members) == previous, "incorrect old inventory")
    archives = [(m3.pinned(old, key+".tar.gz", pin), {k: COMMON[k] for k in files})
                for key, (pin, files) in GROUPS.items()]
    archives.append((m3.pinned(prior, "archives/vm-root.tar.gz", VM_ROOT), members))
    for archive, inputs in archives:
        extract(root, archive, inputs)
    reference = target(root, REFERENCE)
    if not reference.exists():
        with reference.open("xb") as stream:
            stream.write((str(root/m3.UNI)+"\n").encode())
    return inventory(root)


def inventory(root):
    delta = check_new(root)
    for name, digest in COMMON.items():
        m3.pinned(root, name, digest)
    _, legacy = m3.checked_delta(root)
    need(sha256(sums(legacy)).hexdigest() == OLD_SUMS, "legacy inventory mismatch")
    m3.regular(root/REFERENCE)
    need((root/REFERENCE).read_bytes() == (str(root/m3.UNI)+"\n").encode(), "non-local ADT reference")
    files = set(COMMON) | set(legacy) | set(delta) | set(EXTRA)
    need(len(files) == 1412 and stat.S_IMODE((root/m3.VOLUME).stat().st_mode) == 0o400
         and os.access(root/CHECK, os.X_OK), "dependency count or modes")
    return dict(archive_files=len(files), archived_bytes=sum((root/p).stat().st_size for p in files),
                generated_local_paths=1, source_files=len(EXTRA), inherited=len(COMMON),
                legacy=len(legacy), startup=len(delta))


# The relocated trace pair independently runs both vm_aperture subprocesses
# through m3_replay, with its own local-EFI read check in each subprocess.
_RUN = r"""
import os, runpy, sys
old, module, *argv = sys.argv[1:]
def observe(event, data):
    if event == "open" and isinstance(data[0], (str, bytes)):
        name = os.path.realpath(os.fsdecode(data[0]))
        if name == old or name.startswith(old + "/"):
            raise RuntimeError("read from original workspace")
        if os.environ.get("OPD_NOBLE_INDEX") and (name.startswith("/var/lib/apt/lists/")
                or name == "/usr/share/keyrings/ubuntu-archive-keyring.gpg"):
            raise RuntimeError("unexpected system Noble metadata read")
    if event == "subprocess.Popen" and old + "/" in str(data[1]):
        raise RuntimeError("original path passed to subprocess")
    if event == "socket.connect":
        raise RuntimeError("unexpected socket connection")
sys.addaudithook(observe)
sys.path.insert(0, os.getcwd())
sys.argv = [module, *argv]
runpy.run_module(module, run_name="__main__")
"""


def verify(root, *, noble_index=None):
    result = inventory(root)
    with tempfile.TemporaryDirectory(prefix="m3-check-") as tmp:
        env = dict(HOME=tmp, TMPDIR=tmp, PATH="/usr/bin:/bin", LC_ALL="C.UTF-8", UNIXNU_ROOT=str(root/m3.UNI))
        if noble_index is not None:
            need(noble_index.is_absolute(), "absolute Noble directory required")
            env[packages.NOBLE_ENV] = str(noble_index)
        for module, expected in REPLAYS.items():
            command = [sys.executable, "-I", "-B", "-c", _RUN, m3.OLD, module]
            if module == "pid1_trace.trace_pair":
                command.append("--archive")
            output = subprocess.check_output(command, cwd=root/"build-ci", env=env, timeout=420)
            need(sha256(output).hexdigest() == expected, "replay output drift " + module)
    need(inventory(root) == result, "archive changed during replay")
    return dict(**result, replay_sha256=REPLAYS, physical_handoff="HOLD", boot_demonstrated=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--delta-sums", action="store_true", help="print four additional source digests")
    mode.add_argument("--restore", action="store_true", help="restore dependencies from both older checkpoints")
    mode.add_argument("--verify", action="store_true", help="run both offline analyses in a trusted Git export")
    cli.add_argument("root", type=Path)
    cli.add_argument("--old", type=Path, help="21:30 checkpoint folder")
    cli.add_argument("--prior", type=Path, help="23:50 checkpoint folder")
    cli.add_argument("--noble-index", type=Path, help="explicit offline Noble snapshot for --verify")
    args = cli.parse_args()
    if args.noble_index is not None and not args.verify:
        cli.error("--noble-index requires --verify")
    if args.delta_sums:
        for name, digest in EXTRA.items():
            m3.pinned(args.root.absolute(), name, digest)
        sys.stdout.buffer.write(sums(EXTRA))
        return
    root = m3.checked_root(args.root)
    if args.restore:
        if not args.old or not args.prior:
            cli.error("--restore requires --old and --prior")
        need(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077, "private directory required")
        result = restore(root, args.old.absolute(), args.prior.absolute())
    else:
        result = verify(root, noble_index=args.noble_index)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        sys.exit(f"Offline recovery refused. {exc}")
