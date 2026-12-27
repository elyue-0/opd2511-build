"""ArmVirt function probe for the opt-in PE changes, with no OS, storage or device."""
from hashlib import sha256
import json
import secrets
import socket
import struct
import subprocess
import time

from board_timing import optional as opt
from board_timing.check import audit, CPU, need
from entry.rsp import RSP
from handoff.observe import QMP

LOAD, END, TREE, STACK = 0x40400000, 0x40500000, 0x40600000, 0x41fe0000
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
    obj = (work / "clock.o").read_bytes()
    image = (work / "clock.macho").read_bytes()
    need(struct.unpack_from("<4I", obj) == (0xfeedfacf, 0x100000c, 0x80000002, 1), "arm64e object")
    # LLD 22 emits an ARM64_ALL container. Check its actual segment file layout
    # before any raw load. The generated code still contains pacibsp and retab.
    magic, arch, subtype, kind, count, extent, flags = struct.unpack_from("<7I", image)
    need((magic, arch, subtype, kind) == (0xfeedfacf, 0x100000c, 0, 2) and flags & 1 and
         32 + extent < len(image) < END - LOAD, "unexpected Mach-O")
    offset = 32
    segs = {}
    for _ in range(count):
        cmd, size = struct.unpack_from("<2I", image, offset)
        need(8 <= size <= 32 + extent - offset, "bad load command")
        if cmd == 0x19:
            name, va, span, pos, length = struct.unpack_from("<16s4Q", image, offset + 8)
            name = name.rstrip(b"\0")
            if name != b"__PAGEZERO":
                need(name not in segs and va == LOAD + pos and length == span and
                     pos + length <= len(image), "raw mapping")
                segs[name] = (va, va + length)
        if cmd == 0x80000022:
            need(not any(struct.unpack_from("<8I", image, offset + 8)), "unexpected fixups")
        offset += size
    need(offset == 32 + extent and set(segs) == {b"__TEXT", b"__DATA", b"__LINKEDIT"}, "segments")
    out = subprocess.check_output(["llvm-nm-22", "-n", work / "clock.macho"], text=True, timeout=10)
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
    (work / "end.bin").write_bytes(bytes.fromhex("00000014"))
    return syms, sha256(image).hexdigest()


def call(work, syms, blob, target, *, reject=None):
    (work / "tree.bin").write_bytes(blob)
    cmd = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off",
           "-cpu", "max,lpa2=off,cntfrq=19200000", "-smp", "1", "-m", "32", "-S", "-nodefaults", "-display", "none",
           "-monitor", "none", "-serial", "none", "-nic", "none", "-no-reboot",
           "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off"]
    for filename, address in (("clock.macho", LOAD), ("tree.bin", TREE), ("end.bin", END)):
        cmd += ["-device", f"loader,file={filename},addr={address:#x},force-raw=on"]
    proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while not ((work / "g").exists() and (work / "q").exists()):
            need(proc.poll() is None and time.monotonic() < deadline, "TCG not ready")
            time.sleep(0.02)
        with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
            gs.connect(str(work / "g"))
            qs.settimeout(8)
            qs.connect(str(work / "q"))
            g, q = RSP(gs), QMP(qs)
            need(g.read("cpsr") & 15 == 5 and g.read("VBAR") == 0, "expected EL1h reset")
            image = (work / "clock.macho").read_bytes()
            q.call("pmemsave", val=LOAD, size=len(image), filename=str(work / "loaded.bin"))
            need((work / "loaded.bin").read_bytes() == image, "image transfer")
            guard = secrets.randbits(64) or 1
            for vector in (0, 0x200, 0x400, syms["___stack_chk_fail"], END if reject else syms["_panic"]):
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
            q.call("quit")
            need(proc.wait(timeout=8) == 0, "TCG exit")
            return result
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=8)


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
