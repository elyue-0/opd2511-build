"""Run the original and proposed DRAM reads under strict alignment in 32 MiB TCG."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile

from board_entry_memory.check import need, sealed
from board_timing import isolated
from board_timing.host import DERIVED, audit as sources
from boot_contract import dram, host

TREE = 0x40600000
SYMS = ("_opd_dram_call", "_read_dram", "_panic", "___stack_chk_fail", "_observed")
SUPPORT = "6d807af1ecc34add3bef3cf567772d10a55cf25bde85cf0fe646a4dae81d9717"


def build(work, updated):
    dram.stage(work, updated=updated)
    src = sealed(Path(isolated.__file__).with_name("clock_arm64e.c"), SUPPORT)
    preamble, suffix = src.split(b'#include "clock_info.h"')
    need(preamble.endswith(b'#include "device_tree.c"\n') and suffix, "arm64e SecureDT adapter")
    (work/"secure_dt_arm64e.inc").write_bytes(preamble)
    host.compile_test(work, "--target=arm64e-apple-macos13", "-ffreestanding", "-mgeneral-regs-only",
                      "-fno-builtin", "-mstrict-align", "-O2", "-c", host.HERE/"dram_arm64e.c", "-o", "dram.o")
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(isolated.LOAD), "-dead_strip", "-e", "_opd_dram_call",
                    "dram.o", "-o", "dram.macho"], cwd=work, check=True, timeout=10)
    image, segs, listing = isolated.inspect(work, "dram")
    symbols = {name: int(at, 16) for at, _, name in (line.split() for line in listing.splitlines())}
    for key in SYMS:
        low, high = segs[b"__DATA" if key == "_observed" else b"__TEXT"]
        need(low <= symbols[key] <= high-(32 if key == "_observed" else 4), "missing "+key)
    start = symbols["_read_dram"]
    end = min(v for v in symbols.values() if v > start)
    code = image[start-isolated.LOAD:end-isolated.LOAD]
    need(code.startswith(bytes.fromhex("7f2303d5")) and code.count(bytes.fromhex("ff0f5fd6")) == 1,
         "unrecognized arm64e prologue or epilogue")
    return sha256(image).hexdigest(), symbols, end


def call(work, syms, end, blob, *, expected=None, fault=None):
    (work/"tree.bin").write_bytes(blob)
    with isolated.guest(work, "dram", files=(("tree.bin", TREE),)) as g:
        guard = secrets.randbits(64) or 1
        for stop in (syms["___stack_chk_fail"], syms["_panic"], isolated.END):
            need(g.request(f"Z1,{stop:x},4") == "OK", "stop guard")
        for key, value in (("sp", isolated.STACK), ("x0", TREE), ("x1", len(blob)), ("x2", guard),
                           ("x30", isolated.END), ("pc", syms["_opd_dram_call"])):
            g.write64(key, value)
        g.until(syms["_read_dram"])
        need(g.read("SCTLR") & 3 == 2 and g.read("ESR_EL1") == 0 and g.read("cpsr") & 15 == 5,
             "strict alignment and EL1h")
        for pos in range(0, len(blob), 512):
            part = blob[pos:pos+512]
            need(g.memory(TREE+pos, len(part)) == part, "tree readback")
        need(g.request("c")[:3] in ("S05", "T05"), "probe stop")
        pc, esr = g.read("pc"), g.read("ESR_EL1")
        values = struct.unpack("<4Q", g.memory(syms["_observed"], 32))
        if expected is not None:
            base, size = expected
            need(pc == isolated.END and esr == 0 and g.read("sp") == isolated.STACK and
                 values == (base, size, base >> 12, guard), "ARM DRAM output")
            return "returned"
        need(values == (1, 2, 3, 4), "unexpected DRAM result")
        if fault is None:
            need(pc == syms["_panic"] and not esr, "expected width panic")
            return "panic"
        need(pc == 0x200 and esr >> 26 == 0x25 and esr & 0x7f == 0x21, "expected EL1 alignment fault")
        far, elr = g.read("FAR_EL1"), g.read("ELR_EL1")
        need(far == TREE+fault and syms["_read_dram"] <= elr < end, "fault address or PC")
        op = int.from_bytes(g.memory(elr, 4), "little")
        need(op == 0xf9400108 and g.read("x8") == far, "faulting LDR X8,[X8] address")
        return dict(esr=hex(esr), far=hex(far), function_offset=hex(elr-syms["_read_dram"]),
                    instruction=hex(op))


def audit(folder):
    dt, _, _ = sources.sources(sources.WORKSPACE, DERIVED)
    name, pin = host.RECOVERY["native19"]
    archive = folder/name
    report = json.loads(sealed(archive/"result.json", pin))
    saved = sealed(archive/"qemu.adt", report["files"]["qemu.adt"])
    need(report["adt_va_sha256"] == sha256(saved).hexdigest() and saved.index(b"dram-base\0")+36 == 628,
         "saved ADT placement")
    expected = tuple(int(report[k], 16) for k in ("_gDramBase", "_gDramSize"))
    for stage in ("arm_init_target", "SecureDTInit", "arm_vm_init"):
        file = stage+".json"
        observation = json.loads(sealed(archive/file, report["files"][file]))
        need(int(observation["SCTLR"], 16) == 0xfc54793d and int(observation["ESR_EL1"], 16) == 0,
             "unexpected original guest SCTLR or exception")

    def control(width):
        props = [("dram-base", struct.pack("<Q", expected[0])), ("between", b""),
                 ("dram-size", struct.pack("<Q", expected[1])[:width])]
        return dt.node("device-tree", children=[dt.node("chosen", props)])

    outputs = {}
    for updated in (False, True):
        with tempfile.TemporaryDirectory(prefix="opd-align-") as tmp:
            work = Path(tmp).resolve()
            digest, syms, end = build(work, updated)
            aligned = call(work, syms, end, control(8), expected=expected)
            replay = call(work, syms, end, saved, expected=expected if updated else None, fault=628)
            row = dict(arm64_all_sha256=digest, aligned=aligned, archived=replay)
            if updated:
                row["short_property"] = call(work, syms, end, control(4))
            outputs["patched" if updated else "original"] = row
    return dict(scope="Isolated EL1h DRAM reads only. MMU off, SCTLR.A on, diskless 32 MiB TCG.",
                archived_adt_sha256=report["adt_va_sha256"], archived_sctlr="0xfc54793d",
                archived_mmu=True, archived_alignment_check=False, cases=outputs, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-root", type=Path, default=host.ROOT/"chain")
    print(json.dumps(audit(parser.parse_args().chain_root), sort_keys=True, indent=2))
