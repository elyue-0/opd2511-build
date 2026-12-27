"""Exercise the optional post-WFI ArmCpu pre-write path on the host."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from board_timing import optional as opt
from board_timing.check import INTC, audit, mem, need

HERE = Path(__file__).resolve().parent
PATCH = HERE / "armcpu-select-first.patch"
DRIVER = opt.host.DERIVED / "ArmCpu"
PINS = {
    "ArmCpu.cpp": "e88424566b0314776012a30dd45d17bd2e0d7c2f937ec5c06284e076e59029a5",
    "ArmCpuPsciIdle.h": "93b2c75032a9d80062d306d57fae3d43c9027eef535c03883a0c7f2417147a6d",
    "ArmCpuSleep.h": "dc56ff252cd5b62395ec78416ac8841faa935e397e491499013a0e6660b4a0a5",
}


def driver(work, *, patched):
    for name, digest in PINS.items():
        (work / name).write_bytes(mem.sealed(DRIVER / name, digest))
    if patched:
        subprocess.run(["git", "apply", "--whitespace=error", PATCH], cwd=work, check=True, timeout=10)
    return (work / "ArmCpu.cpp").read_text()


@contextmanager
def lab():
    dt, _, _ = audit.sources(audit.WORKSPACE, opt.host.DERIVED)
    with TemporaryDirectory(prefix="opd-irq-") as name:
        work = Path(name)
        source = driver(work, patched=True)
        (work / "select.inc").write_text(opt.fragment(
            source, "static uintptr_t armcpuFindFrame (", "bool ArmCpu::wakeRedistributor"))
        yield dt, work, source


def board(dt, work):
    tree, _ = opt.board_input(dt)
    data, ids, _, digest, _ = audit.evidence(audit.WORKSPACE)
    a = mem.third_observation()["readings"]
    reg = struct.unpack("<4Q", tree[INTC]["reg"])
    bus = struct.unpack("<3Q", tree["/arm-io"]["ranges"])
    stride, = struct.unpack("<Q", tree[INTC]["redistributor-stride"])
    need(ids == sorted(set(ids)) and len(ids) == 8 and stride * len(ids) == reg[3], "geometry")
    need(tree[INTC]["compatible"] == b"arm,gic-v3\0", "controller")
    (work / "evidence.inc").write_text(
        f'constexpr uint64_t cpu[] = {cpp_array(ids)}, mpidr = {a["mpidr"]};\n'
        f'constexpr uint64_t busCells[] = {cpp_array(bus)}, regCells[] = {cpp_array(reg)};\n'
        f'constexpr uint64_t step = {stride};\n')
    return dict(live_dtb_sha256=digest, cpu_reg=ids, boot_mpidr=a["mpidr"], gic=data["gic"],
                observed_gicr_pidr2=None, observed_gicr_typer=None, physical_irq=False)


def cpp_array(items):
    return "{" + ", ".join(map(str, items)) + "}"


def host_fragments(source, work):
    part = opt.fragment
    region = part(source, "  uint64_t bus[3];", "  OSObject *strideValue")
    region += part(source, "  gRedistStride = 0;", "  soc->release ();")
    region += part(source, "  if (!valid || (regions[1]", "  OSSharedPtr<IOMemoryDescriptor> distMemory")
    pidr = part(source, "  if (dist == 0 || (dist & 3)", "  redistBase = static_cast")
    cold = part(source, "  if (secondary || gGicShared != 0", "  gDistMap = distributor;")
    wake = part(source, "  if (secondary ? gGicShared", "  write32 (redist, 0x14,")
    mrs = '  if (local) { __asm__ volatile ("mrs %0, mpidr_el1" : "=r" (affinity)); }'
    need(wake.count(mrs) == 1 and source.count("gDistMap = distributor;") == 1
         and source.index(cold) < source.index("gDistMap = distributor;") < source.index("gGicShared = 1;"),
         "unexpected ArmCpu state order")
    wake = wake.replace(mrs, "  if (local) { affinity = mpidr; }")
    for name, body in (("region", region), ("pidr", pidr), ("cold", cold), ("wake", wake)):
        (work / (name + ".inc")).write_text(body)


def run():
    with lab() as (dt, work, source):
        profile = board(dt, work)
        host_fragments(source, work)
        subprocess.run(["clang++-22", "-std=c++17", "-Wall", "-Wextra", *opt.FLAGS, "-I", work,
                        HERE / "host.cpp", "-o", work / "host"], check=True, timeout=30)
        out = subprocess.run([work / "host"], check=True, capture_output=True, text=True, timeout=10)
        need(not out.stderr, "unexpected host diagnostic")
        calls, rejected, stops = map(int, out.stdout.split())
        need(calls == 40320 * 8 and rejected >= 50 and stops == 3, "missing controls")
        return dict(patch_sha256=sha256(PATCH.read_bytes()).hexdigest(),
                    modified_sha256=sha256(source.encode()).hexdigest(), profile=profile,
                    synthetic_frame_selections=calls, rejected_before_write=rejected,
                    positive_stops_before_write=stops, physical_handoff="HOLD",
                    scope="Host source fragments, modeled properties and registers. No IOKit mapping or IRQ.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
