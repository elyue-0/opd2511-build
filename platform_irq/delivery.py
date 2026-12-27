"""Trace the opt-in ArmCpu startup methods and a virtual timer exception, without XNU."""
from hashlib import sha256
import json
import re
import struct
import subprocess

from board_timing.check import need, select
from board_timing.isolated import END, LOAD, STACK, guest, inspect
from platform_irq.check import HERE, board, lab, opt
from platform_irq.tcg import geometry


def build(work, source, *, linked_idle=False, linked_deadline=False, dispatch=False):
    part = opt.fragment
    pieces = [
        part(source, "static const uint32_t kVirtualTimerPpi", "static bool psciConduit"),
        part(source, "static const uint32_t kSgiPpiEnable", "static const uint32_t kIpiSpiBase"),
        part(source, "static uint32_t read32 (", "static void write64 ("),
        part(source, "static uint64_t counter (void)", "// Which of four ranges"),
        part(source, "static bool waitClear (uintptr_t base, unsigned offset, uint32_t mask)\n{", "// Parks a core"),
        part(source, "bool ArmCpu::initDistributor (void)", "bool ArmCpu::prepareGic (void)"),
        part(source, "void ArmCpu::enableGic (void)", "bool ArmCpu::start (IOService"),
        part(source, "void ArmCpu::enableCPUTimeBase (bool enabled)", "void ArmCpu::quiesceCPU"),
    ]
    (work / "driver.inc").write_text("\n".join(pieces))
    need(not (linked_idle and linked_deadline), "conflicting fixture modes")
    args = ["-DOPD_LINKED_IDLE"] if linked_idle else []
    if dispatch:
        need(linked_deadline, "dispatch requires linked M1")
        args.append("-DOPD_LINKED_DISPATCH")
    if linked_deadline:
        args.append("-DOPD_LINKED_DEADLINE")
    subprocess.run(["clang++-22", *args, "-target", "arm64e-apple-macos13", "-ffreestanding",
                    "-mgeneral-regs-only", "-fno-rtti", "-fno-exceptions", "-O2", "-std=c++17",
                    "-Werror", "-I", work, "-c", HERE / "delivery_arm64e.cpp", "-o", work / "delivery.o"],
                   check=True, timeout=30)
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(LOAD), "-e", "_opd_delivery", "delivery.o",
                    "-o", "delivery.macho"], cwd=work, check=True, timeout=30)
    raw, segments, out = inspect(work, "delivery")
    symbols = {name: int(addr, 16) for addr, _, name in (line.split() for line in out.splitlines())}
    for name, length in (("_vectors", 2048), ("_irq_eret", 4), ("_panic", 4), ("_opd_delivery", 4),
                         ("_witness", 64), ("_armcpu_gic_boot", 32), ("_armcpu_gic_ready", 4)):
        lo, hi = segments[b"__DATA" if name.startswith(("_witness", "_armcpu")) else b"__TEXT"]
        need(lo <= symbols[name] and symbols[name] + length <= hi, "symbol extent " + name)
    vector = symbols["_vectors"]
    need(vector % 2048 == 0 and 0x280 < symbols["_irq_eret"] - vector < 0x300, "IRQ vector")
    for offset in range(0, 2048, 128):
        at = vector + offset - LOAD
        if offset != 0x280:
            need(raw[at:at + 4] == bytes.fromhex("00000014"), "unguarded vector")
    return symbols, sha256(raw).hexdigest()


def call(work, symbols, gd, rd, size, valid, *, before_irq=None, check_idle=None, files=(), icount=False):
    with guest(work, "delivery", files=files, gic=True, icount=icount) as g:
        vector = symbols["_vectors"]
        for offset in range(0, 2048, 128):
            if offset != 0x280 or not valid:
                need(g.request(f"Z1,{vector + offset:x},4") == "OK", "guard")
        need(g.request(f"Z1,{symbols['_panic']:x},4") == "OK", "panic guard")
        for reg, val in (("x0", gd), ("x1", rd), ("x2", size), ("sp", STACK), ("x30", END),
                         ("pc", symbols["_opd_delivery"])):
            g.write64(reg, val)
        need(g.read("CNTFRQ_EL0") == 19_200_000 and
             g.memory(symbols["_opd_delivery"], 4) == bytes.fromhex("7f2303d5"), "frequency or PACIBSP")
        idle = before_irq(g, symbols) if before_irq else None
        if valid:
            g.until(vector + 0x280)
            elr, saved = g.read("ELR_EL1"), g.read("SPSR_EL1")
            state = g.read("cpsr")
            need(state & 0x3cf == 0x3c5 and saved & 0x3cf == 0x345 and
                 symbols["_opd_delivery"] <= elr < symbols["_witness"] and elr % 4 == 0,
                 "exception mode or return PC")
            need(g.read("CNTV_CTL_EL0") & 7 == 5 and
                 g.memory(symbols["_witness"], 16) == bytes([255] * 8 + [0] * 8), "timer not pending")
            entry_sp = g.read("sp")
            g.until(symbols["_irq_eret"])
            need(g.memory(symbols["_irq_eret"], 4) == bytes.fromhex("e0039fd6") and
                 g.read("sp") == entry_sp and g.read("CNTV_CTL_EL0") & 1 == 0, "IRQ exit")
            g.step()
            need(g.read("pc") == elr and g.read("cpsr") & 0x3cf == 0x345, "ERET failed")
        g.until(END)
        need(g.read("sp") == STACK and g.read("ESR_EL1") == 0 and g.read("VBAR") == vector
             and g.read("cpsr") & 0x3cf == 0x3c5, "exception or stack change")
        details = dict(rc=g.read("x0"), vbar=g.read("VBAR"),
                       witness=struct.unpack("<8Q", g.memory(symbols["_witness"], 64)),
                       boot=struct.unpack("<8I", g.memory(symbols["_armcpu_gic_boot"], 32)),
                       ready=struct.unpack("<I", g.memory(symbols["_armcpu_gic_ready"], 4))[0])
        fields, boot = details["witness"], details["boot"]
        if valid:
            need(details["rc"] == 0 and details["ready"] == 1 and fields[:5] == (27, 1, saved, elr, 5)
                 and 0 < fields[6] == g.read("CNTV_CVAL_EL0") <= fields[5] <= fields[7], "guest witness")
            need(boot[0] == 0xffffffff and boot[1] == (1 << 27) | 1 and boot[2] & 0x12 == 0x12
                 and boot[3] & 31 == 8 and boot[4:7] == (0, 0xf8, 1) and boot[7] & 1, "GIC readback")
        else:
            need(details["rc"] == 2 and details["ready"] == 0 and not any(boot)
                 and fields == ((1 << 64) - 1,) + (0,) * 7, "unrejected or late failure")
    trace = (work / "trace").read_text().splitlines()
    if before_irq:
        need(valid and check_idle, "invalid idle trial")
        check_idle(trace)
        return dict(**details, trace=trace, idle=idle)
    verify_trace(trace, valid)
    return dict(**details, trace=trace)


def verify_trace(trace, valid):
    first = "gicv3_dist_read GICv3 distributor read: offset 0xffe8 data 0x3b size 4 secure 0"
    if not valid:
        need(trace == [first], "expected only a distributor ID read")
        return
    need(trace[:3] == [first,
        "gicv3_redist_read GICv3 redistributor 0x0 read: offset 0xffe8 data 0x3b size 4 secure 0",
        "gicv3_redist_read GICv3 redistributor 0x0 read: offset 0x8 data 0x1000011 size 8 secure 0"],
        "unexpected accesses before selection")
    need(trace[41:] == [
        "gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1",
        "gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x1b",
        "gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 0",
        "gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x1b"], "IRQ sequence")
    writes = []
    for record in trace[3:41]:
        match = re.fullmatch(r"gicv3_(dist|redist)_(read|write) GICv3 .+ offset (0x[0-9a-f]+) "
                             r"data (0x[0-9a-f]+) size 4 secure 0", record)
        need(match, "unexpected GIC access")
        if match[2] == "write":
            writes.append((match[1], int(match[3], 16), int(match[4], 16)))
    expected = [("dist", 0, 0x50)] * 2
    expected += [("dist", i, 0xffffffff) for i in range(0x184, 0x1a4, 4)]
    expected += [("redist", off, value) for off, value in
                 ((0x14, 4), (0x10180, 0xffffffff), (0x10080, 0xffffffff),
                  (0x10d00, 0), (0x10280, 0xffffffff))]
    expected += [("redist", i, 0x60808080 if i == 0x10418 else 0x80808080) for i in range(0x10400, 0x10420, 4)]
    expected += [("redist", 0x10100, 0x8000001), ("dist", 0, 0x52)]
    need(writes == expected, "GIC write sequence")


def run():
    with lab() as (dt, work, source):
        profile = board(dt, work)
        symbols, digest = build(work, source)
        gd, rd, rs, fdt = geometry(dt, work, profile, 1)
        timer = select(dt.read_fdt((work / "virt.dtb").read_bytes()), "arm,armv8-timer")
        need(timer.cells("interrupts")[6:9] == [1, 11, 4], "QEMU PPI")
        with (work / "events").open("a") as file:
            file.write("gicv3_icc_iar1_read\ngicv3_icc_eoir_write\ngicv3_redist_set_irq\n")
        negative = call(work, symbols, gd, rd, 0x1ffff, False)
        positive = call(work, symbols, gd, rd, rs, True)
        return dict(macho_sha256=digest, virt_dtb_sha256=fdt, truncated=negative, irq=positive,
                    physical_handoff="HOLD", scope="ArmCpu methods plus test EL1h IRQ vector on QEMU virt. "
                    "No XNU rtclock_intr, IOKit mapping, physical MMIO, CPU_ON or power transition.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
