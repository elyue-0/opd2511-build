"""Replay one authenticated, relocated ArmVirt observation from a trusted Git export.

The input directory holds an exported build-ci, 673 incremental records
(720 with --startup) and 10 old files. Only the scratch copy of three JSON
files acquires local names.
"""
import argparse
from dataclasses import dataclass
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

OLD = "/home/yue/workspace/opd2511"
TRACE = "build-ci/chain/test-6_b7wuta"
HANDOFF = "build-ci/handoff/run-W3ZPE8/0"
EFI_SUFFIX = "/esp/EFI/BOOT/BOOTAA64.EFI"
MAP_SUFFIX = "/workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/Opd2511B22Pkg/Application/Qemu/OUTPUT/QemuRamWitness.map"
SOURCE_SUFFIX = "/Opd2511B22Pkg/Application/Entry.S"
EFI = HANDOFF + EFI_SUFFIX
LINK_MAP = HANDOFF + MAP_SUFFIX
FW = "edk2-clangpdb/Build/ArmVirtQemu-AArch64/DEBUG_CLANGPDB/FV/QEMU_EFI.fd"
UNI = "b33-xnu-work/b33-49gdmrso/UniXNU"
PRELINK = "m1-work/root-prelink/apfs-w08yv6tg"
KERNEL = PRELINK + "/kernel.macho"
VOLUME = "m1-work/volume-bf50583775b5617c/volume.apfs"
REPORT = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"
PINS = {
    EFI: "28a784ed42a8d6b2eacbe00ee39df9a9494bcf9924fd34b41e18cd8f546e78e0",
    HANDOFF + "/nonce": "7d365e25dd0dc19861442d198840a9c0abc57d08ebf563762398a01c1131df1d",
    HANDOFF + SOURCE_SUFFIX: "b598a6dede1925669d887f9225c11676faaa8c4da4e1b57d27cd1ff1d2d48519",
    LINK_MAP: "96781887d95532813ef06bcf2626d1d2eb74906be191b5ff125c2fad6831fdde",
    FW: "8e7f8a8c2e9408395f5b25a6879cc793b326ee2ba42df235ef054634a8cdc575",
    KERNEL: "8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8",
    PRELINK + "/kernel.json": "a3020e0c7a5e69b1d3fd2e066e64f31dce4db1d45903c8e2827f5530cfeae589",
    PRELINK + "/summary.json": "1424f5c4ef21456a8ca8b59f27999d679ad8fda8ccba4a955414d365c47a07af",
    PRELINK + "/mach.development.bcm2837.unstripped.noctf": "17e4266d0fde2414db3f6cbe049fa1d4ad83cf7763cac1ccb9f931e3917c9fb2",
    VOLUME: "bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7",
    "build-ci/adt/out/host/check": "8c31b199b09ac0e45fb8aa3b02324afc195058fdf728040921e28fcc66c9d430",
    UNI + "/scripts/unixnu/__init__.py": "c6ae444a32411f12494607894581cc27d6bfec49c2f5712fe47a26cece5d1007",
    UNI + "/scripts/unixnu/devicetree.py": "7dff66a152ee856d02b68e0cfc72638d9ff9f591006c84c700d34bb71ac7674d",
    UNI + "/scripts/unixnu/util.py": "4ea3213a727fc52760791b48ea45699ce074b4f8dc8bc5c7131b54ef277a95c5",
}

STARTUP_HANDOFF = "build-ci/handoff/run-Mmamdu/0"
STARTUP_REPORT = "83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2"
STARTUP_PINS = {
    **{name: digest for name, digest in PINS.items() if not name.startswith(HANDOFF + "/")},
    STARTUP_HANDOFF + EFI_SUFFIX: "b0062267584589960520c492f07aac9002b8029fb175df7c8286a50712d7bf08",
    STARTUP_HANDOFF + "/nonce": "9f740ba03e7f9edb392c2f27577b7663966242b8a7d2bf0d387fc6db16083fd5",
    STARTUP_HANDOFF + SOURCE_SUFFIX: PINS[HANDOFF + SOURCE_SUFFIX],
    STARTUP_HANDOFF + MAP_SUFFIX: "67a1d6cc330af2995eb2d6e1355d43887206f5e9d7d11756957999923b76bb2e",
}


@dataclass(frozen=True)
class Capture:
    trace: str
    handoff: str
    report: str
    temporary: str
    trace_files: int
    pins: dict

    @property
    def efi(self):
        return self.handoff + EFI_SUFFIX


def capture(startup):
    # Select only from the two known recordings. Never derive names or pins
    # from an unverified directory, even when the other run is also present.
    if startup:
        return Capture("build-ci/chain/test-ljj0hj6t", STARTUP_HANDOFF, STARTUP_REPORT,
                       "tmpab8teuew", 716, STARTUP_PINS)
    return Capture(TRACE, HANDOFF, REPORT, "tmpjcqa69su", 669, PINS)


def need(value, reason):
    if not value:
        raise ValueError(reason)


def checked_root(path):
    root = Path(path).absolute()
    need(root.resolve(strict=True) == root and root.is_dir() and not root.is_relative_to(OLD)
         and not any(c in str(root) for c in ',\n\r"\\'), "require a separate, unlinked archive root")
    return root


def regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path,
         "expected an unlinked local file")
    return info


def pinned(root, relative, digest):
    path = root / relative
    before = regular(path)
    with path.open("rb") as stream:
        need(os.path.samestat(before, os.fstat(stream.fileno()))
             and file_digest(stream, "sha256").hexdigest() == digest, "input drift " + relative)
    return path


def public_marker(marker, report):
    need(marker == str(int(report["nonce"], 16)).encode("ascii") and len(marker) == 20,
         "not the public observation marker")


def encode(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def project(result, args, platform, root, *, startup=False):
    """Rebind six path strings and two dependent digests, check inverse byte for byte."""
    run = capture(startup)
    need(sha256(result).hexdigest() == run.report, "original report drift")
    r, argv, config = json.loads(result), json.loads(args), json.loads(platform)
    need(r["efi_image"] == OLD + "/" + run.efi and r["efi_sha256"] == run.pins[run.efi]
         and r["kernel_sha256"] == PINS[KERNEL] and r["firmware_sha256"] == PINS[FW],
         "original path bindings")
    need(sha256(args).hexdigest() == r["files"]["args.json"]
         and sha256(platform).hexdigest() == r["files"]["platform.json"], "command input drift")
    scratch = f"{OLD}/{run.trace}/{run.temporary}"
    expected = {"-bios": OLD + "/" + FW,
                "-drive": f"if=none,format=raw,file={scratch}/esp.raw,id=e,readonly=on",
                "-gdb": f"unix:{scratch}/g,server=on,wait=off",
                "-qmp": f"unix:{scratch}/q,server=on,wait=off"}
    for option, value in expected.items():
        need(argv.count(option) == 1 and argv[argv.index(option)+1] == value, "archived VM path")
        argv[argv.index(option)+1] = value.replace(OLD + "/", str(root) + "/")
    r["efi_image"] = str(root / run.efi)
    options = config["options"]
    need(options.count("-bios") == 1 and options[options.index("-bios")+1] == expected["-bios"],
         "archived firmware option")
    options[options.index("-bios")+1] = str(root / FW)
    source, local = (OLD + "/").encode(), (str(root) + "/").encode()
    moved_args, moved_config = encode(argv), encode(config)
    reverse = []
    for name, archived, moved in (("args.json", args, moved_args), ("platform.json", platform, moved_config)):
        need(source not in moved and moved.replace(local, source) == archived, "option not reversible")
        digest = sha256(moved).hexdigest()
        reverse.append((digest.encode(), r["files"][name].encode()))
        r["files"][name] = digest
    moved_result = encode(r)
    original = moved_result.replace(local, source)
    for digest, previous in reverse:
        original = original.replace(digest, previous)
    need(source not in moved_result and original == result, "report not reversible")
    return {"result.json": moved_result, "args.json": moved_args, "platform.json": moved_config}


def checked_delta(root, *, startup=False):
    """Authenticate the incremental files before emitting even the first name."""
    run = capture(startup)
    raw = pinned(root, run.trace + "/result.json", run.report).read_bytes()
    need(sha256(raw).hexdigest() == run.report, "result changed during inventory")
    report = json.loads(raw)
    if startup:
        evidence = report.get("startup_trace", {})
        need(evidence.get("device_tree_changed") is False and evidence.get("supplied_cache") is False
             and len(evidence.get("stops", {})) == 15, "startup observation scope")
    names = set(report["files"]) | {"result.json"}
    need(len(names) == run.trace_files and names == {p.name for p in (root / run.trace).iterdir()},
         "unexpected trace inventory")
    sums = {run.trace + "/" + name: digest for name, digest in report["files"].items()}
    sums.update({k: v for k, v in run.pins.items() if k.startswith(run.handoff + "/")})
    sums[run.trace + "/result.json"] = run.report
    for name, digest in sums.items():
        pinned(root, name, digest)
    public_marker((root / run.handoff / "nonce").read_bytes(), report)
    return raw, sums


def originals(root, *, startup=False):
    run = capture(startup)
    raw, members = checked_delta(root, startup=startup)
    for name, digest in run.pins.items():
        if name not in members:
            pinned(root, name, digest)
    return raw, (root / run.trace / "args.json").read_bytes(), (root / run.trace / "platform.json").read_bytes()


# Observe the unmodified verifier in a fresh interpreter. Absolute strings from
# the original machine are never used for I/O. The child must open the local EFI.
_OBSERVE = r"""
import os, runpy, sys
old, efi, *args = sys.argv[1:]
hits, rejected = [], []
def observe(event, data):
    if event == "open" and isinstance(data[0], (str, bytes)):
        name = os.path.realpath(os.fsdecode(data[0]))
        if name == old or name.startswith(old + "/"):
            rejected.append(name)
            raise RuntimeError("reference to original workspace")
        if name == efi:
            hits.append(name)
    if event == "subprocess.Popen" and old + "/" in str(data[1]):
        raise RuntimeError("subprocess referenced original workspace")
sys.addaudithook(observe)
sys.argv = args
runpy.run_path(args[0], run_name="__main__")
if rejected or not hits:
    raise RuntimeError("no confirmed local EFI read")
"""


def replay(path, *, startup=False):
    root = checked_root(path)
    run = capture(startup)
    source = originals(root, startup=startup)
    projection = project(*source, root, startup=startup)
    with tempfile.TemporaryDirectory(prefix="m3-replay-", dir="/tmp") as private:
        scratch = Path(private)
        view = scratch / Path(run.trace).name
        view.mkdir(mode=0o700)
        for item in (root / run.trace).iterdir():
            data = projection[item.name] if item.name in projection else item.read_bytes()
            (view / item.name).write_bytes(data)
        env = dict(HOME=private, TMPDIR=private, PATH="/usr/bin:/bin", LC_ALL="C.UTF-8",
                   UNIXNU_ROOT=str(root / UNI))
        command = [sys.executable, "-I", "-B", "-c", _OBSERVE, OLD, str(root / run.efi),
                   "offline/vm_aperture.py", str(view), "--kernel", str(root / KERNEL),
                   "--sha256", PINS[KERNEL]]
        proc = subprocess.run(command, cwd=root / "build-ci", env=env, stdout=subprocess.PIPE, check=True)
        proof = json.loads(proc.stdout)
        need(proof["physical_handoff"] == "HOLD" and proof["boot_demonstrated"] is False and
             proof["bsd_task"]["el0_observed"] is False and proof["kernel_sha256"] == PINS[KERNEL],
             "unexpected guest observation scope")
        if startup:
            need(proof["snapshots"] == 128, "unexpected startup snapshot count")
        need(originals(root, startup=startup) == source, "archive changed during replay")
        return dict(original_result_sha256=run.report, original_args_sha256=sha256(source[1]).hexdigest(),
                    original_platform_sha256=sha256(source[2]).hexdigest(),
                    original_files=run.trace_files + len(run.pins), local_efi_read=True, observation=proof)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--startup", action="store_true",
                     help="select the pinned test-ljj0hj6t startup recording instead of test-6_b7wuta")
    cli.add_argument("--delta-sums", action="store_true",
                     help="only inventory the named live or archived source before packaging")
    opt = cli.parse_args()
    try:
        if opt.delta_sums:
            _, members = checked_delta(opt.archive.absolute(), startup=opt.startup)
            for name in sorted(members):
                print(members[name], name, sep="  ")
        else:
            print(json.dumps(replay(opt.archive, startup=opt.startup), indent=2))
    except subprocess.CalledProcessError as err:
        sys.exit(f"Offline verifier exited with status {err.returncode}")
    except (ValueError, OSError) as err:
        sys.exit(f"Replay refused. {err}")
