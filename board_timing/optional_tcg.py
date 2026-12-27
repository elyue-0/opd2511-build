"""ArmVirt function probe for the opt-in PE changes, with no OS, storage or device."""
from hashlib import sha256
import json
import secrets
import struct
import subprocess

from board_timing import optional as opt
from board_timing.check import audit, CPU, need
from board_timing.isolated import END, LOAD, STACK, guest, inspect

TREE = 0x40600000
SYMBOLS = ("_opd_clock_call", "_pe_identify_machine", "_panic", "_gPEClockFrequencyInfo",
           "_ml_timebase_scale_num", "_ml_timebase_scale_den", "_opd_ticks", "___stack_chk_guard", "___stack_chk_fail")
TICKS = (0, 1, 2, 3, 4, 5, 19, 19_200_000, 24_000_000, 0x7fffffff, 0x80000000, 0xffffffff, (1 << 55) + 3)


def build(work):
    routines = (opt.XNU / "osfmk/arm64/machine_routines.c").read_text()
    conversions = opt.fragment(routines, "static inline uint64_t\ntimebase_from_counter(", "/*\n * Assumes fiq, irq disabled.")
    (work / "conversions.inc").write_text("#define TIMEBASE_SCALE_NO_SHIFT 64\n" + conversions)
    (work / "pe_target.inc").write_text(
        (work / "pe_host.inc").read_text().split('#include "clock_info.h"', 1)[1])
    subprocess.run(["clang-22", "-target", "arm64e-apple-macos13", "-ffreestanding", "-mgeneral-regs-only",
                    "-fno-builtin", "-O2", "-Werror", "-std=gnu11", "-I", work,
                    "-c", opt.HERE / "clock_arm64e.c", "-o", work / "clock.o"], check=True, timeout=30)
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(LOAD), "-dead_strip", "-e", "_opd_clock_call",
                    "clock.o", "-o", "clock.macho"], cwd=work, check=True, timeout=30)
    image, segs, out = inspect(work, "clock")
    syms = {s: int(addr, 16) for addr, _, s in (line.split() for line in out.splitlines()) if s in SYMBOLS}
    for i, name in enumerate(SYMBOLS):
        lo, hi = segs[b"__TEXT" if i < 3 or name == "___stack_chk_fail" else b"__DATA"]
        size = {"_gPEClockFrequencyInfo": 200, "_opd_ticks": 16 * len(TICKS)}.get(name, 4)
        need(lo <= syms[name] and syms[name] + size <= hi, "symbol " + name)
    start = syms["_pe_identify_machine"] - LOAD
    following = min(int(line.split()[0], 16) for line in out.splitlines() if int(line.split()[0], 16) > start + LOAD)
    code = image[start:following - LOAD]
    need(code.startswith(bytes.fromhex("7f2303d5")), "arm64e prologue")
    reads = [i for i in range(0, len(code), 4) if struct.unpack_from("<I", code, i)[0] & ~31 == 0xd53be000]
    need(len(reads) == 1, "ambiguous CNTFRQ read")
    syms["cntfrq"] = LOAD + start + reads[0]
    need(code.count(bytes.fromhex("ff0f5fd6")) == 1, "ambiguous return site")
    syms["retab"] = LOAD + start + code.index(bytes.fromhex("ff0f5fd6"))
    return syms, sha256(image).hexdigest()


def call(work, syms, blob, target, *, reject=None):
    (work / "tree.bin").write_bytes(blob)
    with guest(work, "clock", files=(("tree.bin", TREE),)) as g:
        guard = secrets.randbits(64) or 1
        for vector in (syms["___stack_chk_fail"], END if reject else syms["_panic"]):
            need(g.request(f"Z1,{vector:x},4") == "OK", "fault guard")
        for reg, value in (("sp", STACK), ("x0", TREE), ("x1", len(blob)), ("x2", target),
                           ("x3", guard), ("x30", END), ("pc", syms["_opd_clock_call"])):
            g.write64(reg, value)
        g.until(syms["_pe_identify_machine"])
        need(g.read("CNTFRQ_EL0") == 19_200_000 and g.read("x30") != END, "counter or caller")
        need(g.memory(syms["___stack_chk_guard"], 8) == guard.to_bytes(8, "little"), "stack guard")
        for pos in range(0, len(blob), 512):
            chunk = blob[pos:pos + 512]
            need(g.memory(TREE + pos, len(chunk)) == chunk, "ADT changed")
        if reject == "zero":
            need(g.request(f"Z1,{syms['cntfrq']:x},4") == "OK", "early rejection guard")
        else:
            g.until(syms["cntfrq"])
            ins = int.from_bytes(g.memory(syms["cntfrq"], 4), "little")
            need(ins & ~31 == 0xd53be000 and ins & 31 != 31, "MRS CNTFRQ encoding")
            g.step()
            need(g.read(f"x{ins & 31}") == 19_200_000, "unexpected MRS result")
        if not reject:
            g.until(syms["retab"])
            need(g.memory(syms["retab"], 4) == bytes.fromhex("ff0f5fd6"), "PE return opcode")
        g.until(syms["_panic"] if reject else END)
        need(g.read("ESR_EL1") == 0 and (reject or g.read("sp") == STACK), "fault or stack change")
        result = None
        if not reject:
            info = g.memory(syms["_gPEClockFrequencyInfo"], 200)
            scale = b"".join(g.memory(syms[s], 4) for s in SYMBOLS[4:6])
            result = opt.CLOCK.unpack(info + scale)
            num, den = result[-2:]
            actual = g.memory(syms["_opd_ticks"], 16 * len(TICKS))
            for i, tick in enumerate(TICKS):
                wanted = (tick * num // den, ((tick & 0xffffffff) * den + num - 1) // num)
                need(struct.unpack_from("<QQ", actual, i * 16) == wanted, "tick conversion")
        return result


def run():
    with opt.laboratory() as (dt, work, _):
        tree, blob = opt.board_input(dt)
        syms, digest = build(work)
        rows = {}
        for target, control in opt.controls():
            for name, data in (("board-projection", blob), ("saved-armvirt", control)):
                expected = opt.observe(work, data, target)
                result = call(work, syms, data, target)
                need(result == expected, "ARM and sanitized host disagree")
                rows[f"{name}-{target}"] = dict(clock_fields=result[:10], scale=result[-2:])
        tree[CPU]["timebase-frequency"] = bytes(4)
        invalid = audit.pack_adt(dt, tree)
        opt.observe(work, invalid, 24_000_000, reject="OPD2511 zero timebase-frequency")
        call(work, syms, invalid, 24_000_000, reject="zero")
        tree[CPU]["timebase-frequency"] = struct.pack("<I", 24_000_000)
        mismatch = audit.pack_adt(dt, tree)
        opt.observe(work, mismatch, 24_000_000, reject="OPD2511 counter disagrees with CNTFRQ_EL0")
        call(work, syms, mismatch, 24_000_000, reject="mismatch")
        return dict(macho_sha256=digest, symbols={s: hex(addr) for s, addr in syms.items()}, cases=rows,
                    zero_counter="reached panic", mismatch="reached panic", virtual_cntfrq=19_200_000,
                    conversions_per_case=2 * len(TICKS), physical_handoff="HOLD",
                    scope="TCG function call, arm64e object in LLD ARM64_ALL image. No kernel boot, IRQ or MMIO.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
