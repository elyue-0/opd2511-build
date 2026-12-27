"""Apply the opt-in OPD2511 clock patch only to four disposable source copies."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from board_timing import check, host
from board_timing.check import audit, mem, need

HERE = Path(__file__).resolve().parent
XNU = host.DERIVED / "xnu"
PATCH = HERE / "optional-clocks.patch"
PE = "pexpert/arm/pe_identify_machine.c"
MIB = "bsd/kern/kern_mib.c"
CPU = "iokit/Kernel/IOCPU.cpp"
PLATFORM = "iokit/Kernel/IOPlatformExpert.cpp"
PINS = {
    PE: "80ff81658a0fc10e4e216b4d74b6f73a0c398c3bb5e8088e2b23a84ea052d83b",
    MIB: "44c4406e8b18c35f5fcc6a6b6013db4121e7b6913a758fe824fee15e95a4b8f7",
    CPU: "832013e8681fab08cc9552a060a631786b372716a3b78ef3ed1b1edf544a9d13",
    PLATFORM: "c5783c32c125aa1d3245acda1edba91f6284c9271c0374b307c8140b5c34a7b5",
}
CONTROLS = {
    0: ("test-3ljw3elo", "40213b46d025c1e1da6ec9418afc20df1210cb210b62dc246857042f467497de"),
    24_000_000: ("test-5dbunzfm", "d7da4f7136225caccf6b72f250729e1426a5a4ac49a5a4321a9bbc5f96c35dae"),
}
CLOCK = struct.Struct("<25Q2I")
FLAGS = ["-O2", "-Werror", "-fsanitize=undefined,address", "-fno-sanitize-recover=all"]


def board_input(dt):
    data, ids, _, digest, _ = audit.evidence(audit.WORKSPACE)
    fdt = mem.sealed(mem.ARCHIVE / "live-opd2511-20261225.dtb", digest)
    third = mem.third_observation()
    need(third["fixed_center"] and not third["xnu_tested"], "third observation scope")
    a = third["readings"]
    profile = check.discover(dt, dt.read_fdt(fdt), data["gic"], ids, a["counter_hz"], int(a["mpidr"], 16))
    return check.projection(dt, profile)


def controls():
    for target, (case, digest) in CONTROLS.items():
        folder = HERE.parent / "chain" / case
        if not folder.exists():  # Detached worktree beside the archived main checkout.
            folder = audit.WORKSPACE / "build-ci/chain" / case
        yield target, mem.sealed(folder / "qemu.adt", digest)


def fragment(source, start, end):
    need(source.count(start) == 1, "ambiguous source fragment: " + start)
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def compile_copies(work):
    for path, digest in PINS.items():
        dst = work / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(mem.sealed(XNU / path, digest))
    subprocess.run(["git", "apply", "--whitespace=error", PATCH], cwd=work, check=True, timeout=10)
    files = {k: (work / k).read_text() for k in PINS}
    # Use the original host shim and SecureDT code for both non-privileged callers.
    original = host.compile_pe(XNU / "pexpert", work)
    (work / "identify.inc").write_text(fragment(files[PE], "/* Local declarations */", "extern void     fleh_fiq_generic"))
    caller = (HERE.parent / "board/pe_check.c").read_text().split("typedef int boolean_t;", 1)[0]
    (work / "pe_host.inc").write_text(caller)
    (work / "frequency.inc").write_text(fragment(files[MIB], "#define HW_LOCAL_FREQUENCY ", "/*"))
    (work / "iocpu.inc").write_text(fragment(files[CPU], "// Correct the bus, cpu and timebase", "super::setProperty"))
    (work / "platform.inc").write_text(fragment(files[PLATFORM], "// Correct the bus frequency", "gPlatformInterrupt"))
    subprocess.run(["clang-22", "-std=gnu11", *FLAGS, "-I", work, HERE / "clock_host.c",
                    "-o", work / "patched"], check=True, timeout=30)
    for mode in (0, 1):
        subprocess.run(["clang++-22", "-std=c++17", *FLAGS, "-D__arm64__=1", f"-DDEVELOPMENT={mode}",
                        "-I", work, HERE / "clock_publish.cpp", "-o", work / f"publish{mode}"],
                       check=True, timeout=30)
    return original


@contextmanager
def laboratory():
    dt, _, _ = audit.sources(audit.WORKSPACE, host.DERIVED)
    with TemporaryDirectory(prefix="opd-clock-") as tmp:
        work = Path(tmp)
        original = compile_copies(work)
        yield dt, work, original


def observe(work, blob, target, *, reject=None, counter_hz=19_200_000):
    p = subprocess.run([work / "patched", str(target), str(counter_hz)], input=blob, capture_output=True, timeout=5)
    if reject:
        need(p.returncode == 3 and not p.stdout and p.stderr == (reject + "\n").encode(),
             f"unexpected refusal: {p.returncode}, {p.stderr!r}")
        return
    need(p.returncode == 0 and not p.stderr and len(p.stdout) == CLOCK.size,
         f"patched PE: {p.returncode}, {p.stderr!r}")
    fields = CLOCK.unpack(p.stdout)
    for mode in (0, 1):
        out = subprocess.run([work / f"publish{mode}"], input=p.stdout[:-8], capture_output=True, timeout=5)
        expected = [fields[12], fields[15], fields[9], fields[0]]
        need(out.returncode == 0 and not out.stderr and list(map(int, out.stdout.split())) == expected,
             f"IOKit/sysctl harness: {out.stderr!r}")
    need(fields[2] == fields[9] > 0 and all(fields[i] for i in (4, 6, 8, 26)), "invalid denominator")
    return fields


def run():
    with laboratory() as (dt, work, original):
        _, blob = board_input(dt)
        cases = {}
        for target, control in controls():
            diagnostic = host.clocks(original, blob, target, missing_bus=True)
            fields = observe(work, blob, target)
            hz, scale = (target, (5, 4)) if target else (19_200_000, (1, 1))
            need(fields == (0, 0, hz, 0, 1, 0, 1, 0, 1, hz) + (0,) * 15 + scale, "projection mismatch")
            positive = observe(work, control, target)
            baseline = host.clocks(original, control, target)
            need(baseline == [24_000_000, 1_000_000_000, hz, *scale] and
                 positive[:10] == (24_000_000, 1_000_000_000, hz, 24_000_000, 1, 83, 2, 1, 1, hz)
                 and positive[-2:] == scale, "ArmVirt ADT regression")
            cases[str(target)] = dict(frozen_ubsan=diagnostic, patched_pe_hz=hz, scale=scale,
                                      bus_hz=None, cpu_hz=None, armvirt_clock_fields=positive[:10])
        return dict(patch_sha256=sha256(PATCH.read_bytes()).hexdigest(), cases=cases,
                    modified_sha256={p: sha256((work / p).read_bytes()).hexdigest() for p in PINS},
                    scope="Host fragments only. No linked kernel, IOKit registration or hardware validation.",
                    physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
