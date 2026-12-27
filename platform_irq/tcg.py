"""Read the disposable QEMU virt GICR frames through the checked ArmCpu selector."""
from hashlib import sha256
import json
import struct
import subprocess

from board_timing.check import need, select
from board_timing.isolated import END, LOAD, STACK, guest, inspect, machine
from platform_irq.check import HERE, board, lab, opt


def build(work, source):
    text = "".join(opt.fragment(source, f"static uint{n}_t read{n} (", f"static void write{n}")
                   for n in (32, 64))
    (work / "accessors.inc").write_text(text)
    subprocess.run(["clang++-22", "-target", "arm64e-apple-macos13", "-ffreestanding",
                    "-mgeneral-regs-only", "-fno-rtti", "-fno-exceptions", "-O2", "-std=c++17",
                    "-Werror", "-I", work, "-c", HERE / "select_arm64e.cpp", "-o", work / "select.o"],
                   check=True, timeout=30)
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(LOAD), "-dead_strip", "-e", "_opd_find", "select.o", "-o",
                    "select.macho"], cwd=work, check=True, timeout=30)
    raw, segments, out = inspect(work, "select")
    symbols = {name: int(addr, 16) for addr, _, name in (line.split() for line in out.splitlines())}
    entry, probe = symbols["_opd_find"], symbols["_armcpu_gic_typer_probe"]
    for address, area, length in ((entry, b"__TEXT", 4), (probe, b"__DATA", 8)):
        low, high = segments[area]
        need(low <= address and address + length <= high, "symbol outside expected segment")
    return entry, probe, sha256(raw).hexdigest()


def geometry(dt, work, profile, cpus):
    subprocess.run(machine(gic=True, cpus=cpus, dump=True), cwd=work, check=True, timeout=10,
                   capture_output=True)
    blob = (work / "virt.dtb").read_bytes()
    root = dt.read_fdt(blob)
    gic = select(root, "arm,gic-v3")
    addrs = [dt.number(n.cells("reg")) for n in root.walk() if n.strings("device_type") == ["cpu"]]
    (gd, gs), (rd, rs) = dt.registers(gic)
    need(gic.parent is root and gd > 0 and gs >= 0x10000 and gd + gs <= rd and rs >= 0x20000 * cpus
         and rd + rs <= 0x40000000 and sorted(addrs) == list(range(cpus)), "virt layout")
    need(all(addr + length <= a or addr >= a + n for a, n in profile["gic"]["reg"]
             for addr, length in ((gd, gs), (rd, rs))), "board overlap")
    events = [f"gicv3_{device}_{op}" for device in ("redist", "dist")
              for op in ("read", "write", "badread", "badwrite")]
    (work / "events").write_text("\n".join(events) + "\n")
    return gd, rd, rs, sha256(blob).hexdigest()


def run():
    with lab() as (dt, work, source):
        profile = board(dt, work)
        entry, probe, digest = build(work, source)
        cpus = 2
        _, rd, rs, fdt = geometry(dt, work, profile, cpus)
        # An independent oracle for the two contiguous QEMU 8.2 GICv3 frames.
        # CPU1 has Last set. No SM8850 frame values are supplied to the guest.
        typer = (0x01000001, 0x101000111)
        cases = ((0, rs, 0, rd, 1), (1, rs, 0, rd + 0x20000, 2), (cpus, rs, 0, 0, 2),
                 (1, 0x3ffff, 0, 0, 1), (1, rs, 0x20000, rd + 0x20000, 2),
                 (0, 0x1ffff, 0, 0, 0), (0, rs, 0x12345, 0, 0))
        rows, expected = [], []
        with guest(work, "select", cpus=cpus, gic=True) as g:
            previous = bytes([255] * 8)
            need(g.memory(probe, 8) == previous, "probe sentinel")
            for affinity, size, step, wanted, scanned in cases:
                for reg, val in (("x0", rd), ("x1", size), ("x2", step), ("x3", affinity),
                                 ("sp", STACK), ("x30", END), ("pc", entry)):
                    g.write64(reg, val)
                g.until(END)
                need(g.read("sp") == STACK and g.read("ESR_EL1") == 0, "fault or stack change")
                if scanned:
                    previous = struct.pack("<II", 0x20000 * (scanned - 1), typer[scanned - 1] & 0xffffffff)
                need(g.read("x0") == wanted and g.memory(probe, 8) == previous, "frame mismatch")
                for i in range(scanned):
                    prefix = f"gicv3_redist_read GICv3 redistributor {i:#x} read: offset "
                    expected += [prefix + "0xffe8 data 0x3b size 4 secure 0",
                                 prefix + f"0x8 data {typer[i]:#x} size 8 secure 0"]
                rows.append(dict(affinity=affinity, size=hex(size), stride=hex(step),
                                 result=hex(g.read("x0")), scanned=scanned))
        trace = (work / "trace").read_text().splitlines()
        need(trace == expected, f"unexpected GIC access: {trace!r}")
        return dict(macho_sha256=digest, virt_dtb_sha256=fdt, cases=rows, trace=trace,
                    physical_handoff="HOLD", scope="QEMU virt GICR reads only. No board MMIO or IRQ.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
