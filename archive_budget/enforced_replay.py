"""Offline replay of two independent, pinned standalone ArmVirt observations.

Select the 59-file early recording by default or the 122-file headless
continuation with --advance. Both inherit five dependency files. Replay
from a separate trusted Git export with an explicit external kernel. Neither
manifest contains a kernel. No original file is rewritten.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from archive_budget import m3_replay as m3
from archive_budget.m3_replay import need

TRACE = "build-ci/chain/test-6bpxziwq"
HANDOFF = "build-ci/handoff/run-onexZm/0"
EFI = HANDOFF + m3.EFI_SUFFIX
MARKER = HANDOFF + "/nonce"
REPORT = "f7c134ec2c4246aef5860a72a14129a7e616827d8d0c4146ae6487b9ff5e5c6f"
KERNEL = "cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121"
STATUS = "QEMU_EBS_XNU_ARM_VM_INIT_ENTRY"
HANDOFF_PINS = {
    EFI: "abb665e8f89bcf52545400d81c89fd44f30782c6a06be4ae180e79b1132654b4",
    MARKER: "719c3bdb8862056d40dcfa0f0f1b05606f698854c46d9918a4e21f03d4ff9af9",
}
ADVANCE_TRACE = "build-ci/chain/test-5rt9skmo"
ADVANCE_HANDOFF = "build-ci/handoff/run-odyY2d/0"
ADVANCE_REPORT = "117c970624429a86649412d15c6f16c834d36a770a8c400ba88f0e4f94b92dde"
ADVANCE_PINS = {
    ADVANCE_HANDOFF + m3.EFI_SUFFIX: "6ef71b7373ff134abaf67fbe4b44d6e492884239cd8f8eb2848063fa9a909518",
    ADVANCE_HANDOFF + "/nonce": "c5a6d86b37c76b14bfc43779aa4c9c355661b30ae4b1fe17a675f32c617c7a2f",
}
ADVANCE_SUMS = "21c0bf998f236b9a0372eb168786778517948c1ed98db3ceaaa4a78f5b9caab0"
PANIC = "image4 interface not available @kern_trustcache.c:592"
CHECK = "build-ci/adt/out/host/check"
INHERITED = {k: v for k, v in m3.PINS.items() if k in (m3.FW, CHECK) or k.startswith(m3.UNI + "/")}
DELTA_SUMS = "37f8922627813791ab8dcd8806f09ef77b4e2566c373b8287b8d7ef2408446a6"
DEPENDENCY_SUMS = "b38d7f5c8bac665c2ec8f3c6c7a6a6270eebffa81bf9752bf767138ea638fb5b"


def capture(advance):
    if advance:
        return m3.Capture(ADVANCE_TRACE, ADVANCE_HANDOFF, ADVANCE_REPORT,
                          "tmpy3ugxtx7", 120, ADVANCE_PINS)
    return m3.Capture(TRACE, HANDOFF, REPORT, "tmpu8vrkvy7", 57, HANDOFF_PINS)


def sums(members):
    return "".join(f"{members[k]}  {k}\n" for k in sorted(members)).encode("ascii")


def inherited(root):
    need(len(INHERITED) == 5 and sha256(sums(INHERITED)).hexdigest() == DEPENDENCY_SUMS,
         "inherited set changed")
    for name, digest in INHERITED.items():
        m3.pinned(root, name, digest)
    need(os.access(root / CHECK, os.X_OK), "host SecureDT checker is not executable")
    return INHERITED


def read_report(root, *, advance=False):
    run = capture(advance)
    raw = m3.pinned(root, run.trace + "/result.json", run.report).read_bytes()
    need(sha256(raw).hexdigest() == run.report, "source result changed")
    report = json.loads(raw)
    need(report["kernel_sha256"] == KERNEL and report["efi_sha256"] == run.pins[run.efi]
         and report["efi_image"] == m3.OLD + "/" + run.efi and report["firmware_sha256"] == INHERITED[m3.FW]
         and report["fileset"] is False and report["boot_demonstrated"] is False
         and report["physical_handoff"] == "HOLD", "unexpected evidence binding")
    if advance:
        late = report["advance"]
        need(report["entry_status"] == STATUS and report["status"] == late["status"] == "HOLD"
             and "early_enforcement" not in report and late["vm_return_verified"] is True
             and late["stages"][0] == "vm_return" and len(late["stages"]) == 14
             and late["stages"][-2:] == ["_trust_cache_runtime_init", "_panic"]
             and late["reason"] == PANIC, "unexpected continuation scope")
    else:
        need(report["status"] == STATUS and "advance" not in report and "early_enforcement" in report,
             "unexpected early observation scope")
    return report


def checked_delta(root, *, advance=False):
    run = capture(advance)
    report = read_report(root, advance=advance)
    names = set(report["files"]) | {"result.json"}
    need(len(names) == run.trace_files and names == {p.name for p in (root / run.trace).iterdir()},
         "trace inventory")
    members = {run.trace + "/" + k: v for k, v in report["files"].items()}
    members.update({run.trace + "/result.json": run.report, **run.pins})
    expected = ADVANCE_SUMS if advance else DELTA_SUMS
    need(len(members) == run.trace_files + 2 and sha256(sums(members)).hexdigest() == expected, "delta inventory")
    for path, digest in members.items():
        m3.pinned(root, path, digest)
    marker = (root / run.handoff / "nonce").read_bytes()
    need(marker == str(int(report["nonce"], 16)).encode("ascii") and len(marker) == (20 if advance else 19),
         "public marker mismatch")
    return members


def kernel_input(root, path):
    kernel = Path(path).absolute()
    need(not kernel.is_relative_to(root), "supply a separate read-only kernel outside the archive")
    return m3.pinned(kernel.parent, kernel.name, KERNEL)


def project(root, files, *, advance=False):
    """Relocate six pinned JSON strings and two digests in a private view only."""
    run = capture(advance)
    raw = files["result.json"]
    need(sha256(raw).hexdigest() == run.report, "result drift")
    report = json.loads(raw)
    src = (m3.OLD + "/").encode("ascii")
    dst = json.dumps(str(root) + "/")[1:-1].encode("ascii")
    need(dst != src and src not in dst, "ambiguous destination")
    moved = {}
    inverse = {}
    for name, count in (("args.json", 4), ("platform.json", 1)):
        data = files[name]
        old = report["files"][name]
        need(sha256(data).hexdigest() == old and data.count(src) == count, "command binding drift")
        moved[name] = data.replace(src, dst)
        need(moved[name].replace(dst, src) == data, "ambiguous command projection")
        digest = sha256(moved[name]).hexdigest()
        inverse[digest.encode()] = old.encode()
        report["files"][name] = digest
    need(raw.count(src) == 1 and report["efi_image"] == m3.OLD + "/" + run.efi, "unexpected EFI binding")
    report["efi_image"] = str(root / run.efi)
    moved["result.json"] = m3.encode(report)
    original = moved["result.json"].replace(dst, src)
    for after, before in inverse.items():
        original = original.replace(after, before)
    need(original == raw and not any(src in data for data in moved.values()), "non-reversible projection")
    return moved


def make_view(root, private, delta, *, advance=False):
    run = capture(advance)
    files = {}
    for path, digest in delta.items():
        if path.startswith(run.trace + "/"):
            data = (root / path).read_bytes()
            need(sha256(data).hexdigest() == digest, "trace changed during projection")
            files[Path(path).name] = data
    files.update(project(root, files, advance=advance))
    view = private / Path(run.trace).name
    view.mkdir(mode=0o700)
    for name, data in files.items():
        with (view / name).open("xb") as stream:
            need(stream.write(data) == len(data), "short scratch write")
    return view


# The Git export and local toolchain are trusted. Observe the unchanged verifier
# in isolation. The only allowed read from the old area is the explicitly
# selected, digest-pinned kernel. Each subprocess must match its exact arguments.
_OBSERVE = r"""
import os, runpy, sys
old, kernel, efi, marker, fw, check, view, expected, mode = sys.argv[1:]
required = {efi, marker, fw, kernel}
commands = [(check, view+"/boot_args.bin", view+"/qemu.adt", "62500000"),
            ("llvm-nm-22", "-m", kernel)]
if mode == "advance":
    commands.append(commands[0])  # adt.verify_advance repeats the SecureDT host check
elif mode != "early":
    raise RuntimeError("unknown recording")
rejected = []
def refuse():
    rejected.append(True)
    raise RuntimeError("unexpected workspace access or subprocess")
def observe(event, data):
    if event == "open" and isinstance(data[0], (bytes, str)):
        name = os.path.realpath(os.fsdecode(data[0]))
        if name == kernel:
            if data[2] & (os.O_WRONLY | os.O_RDWR | os.O_TRUNC | os.O_CREAT | os.O_APPEND):
                refuse()
        elif name == old or name.startswith(old + "/"):
            refuse()
        required.discard(name)
    elif event == "subprocess.Popen":
        if not commands or tuple(map(os.fspath, data[1])) != commands[0] or os.fspath(data[0]) != commands[0][0]:
            refuse()
        commands.pop(0)
    elif event == "socket.connect":
        refuse()
sys.addaudithook(observe)
sys.argv = ["chain/verify_saved.py", view, "--kernel", kernel, "--sha256", expected]
if mode == "early":
    sys.argv.append("--require-enforced-defaults")
runpy.run_path(sys.argv[0], run_name="__main__")
if rejected or required or commands:
    raise RuntimeError("incomplete local verification")
"""


def run_verifier(root, view, kernel, *, advance=False):
    run = capture(advance)
    private = str(view.parent)
    env = dict(HOME=private, TMPDIR=private, PATH="/usr/bin:/bin", LC_ALL="C.UTF-8",
               UNIXNU_ROOT=str(root / m3.UNI))
    cmd = [sys.executable, "-I", "-B", "-c", _OBSERVE, m3.OLD, kernel,
           root / run.efi, root / run.handoff / "nonce", root / m3.FW, root / CHECK,
           view, KERNEL, "advance" if advance else "early"]
    return subprocess.run(cmd, cwd=root / "build-ci", env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=90)


def replay(archive, path, *, advance=False):
    root = m3.checked_root(archive)
    kernel = kernel_input(root, path)
    delta = checked_delta(root, advance=advance)
    inherited(root)
    with tempfile.TemporaryDirectory(prefix="strict-replay-", dir="/tmp") as tmp:
        view = make_view(root, Path(tmp), delta, advance=advance)
        proc = run_verifier(root, view, kernel, advance=advance)
        if proc.returncode:
            raise ValueError("offline verifier refused: " + (proc.stderr.strip().splitlines() or ["unknown"])[-1])
        status = "HOLD" if advance else STATUS
        expected = f"{view.name} QEMU evidence verified HOLD {PANIC}\n" if advance else ""
        expected += f"{status} {view.name} replayed, failed-EBS control rejected\n"
        need(proc.stdout == expected, "unexpected replay output")
    need(checked_delta(root, advance=advance) == delta and kernel_input(root, kernel) == kernel,
         "input changed during replay")
    inherited(root)
    report = read_report(root, advance=advance)
    section = "advance" if advance else "early_enforcement"
    return dict(original_result_sha256=capture(advance).report, delta_files=len(delta),
                inherited_files=len(INHERITED), kernel_sha256=KERNEL, external_kernel=True,
                local_efi_read=True, local_firmware_read=True, local_marker_read=True,
                status=status, **{section: report[section]}, boot_demonstrated=False, physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--advance", action="store_true", help="select the independent headless Image4 stop")
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--delta-sums", action="store_true")
    mode.add_argument("--dependency-sums", action="store_true")
    mode.add_argument("--kernel", type=Path, help="explicit external 52137415235 standalone for offline replay")
    opt = cli.parse_args()
    try:
        if opt.kernel is not None:
            print(json.dumps(replay(opt.archive, opt.kernel, advance=opt.advance), indent=2))
        else:
            root = opt.archive.absolute()
            members = checked_delta(root, advance=opt.advance) if opt.delta_sums else inherited(root)
            sys.stdout.buffer.write(sums(members))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"Replay refused. {exc}")
