"""Source-only cold stack and VBAR ordering for the pinned 4 KiB profile.

This module never writes to the source tree, a kernel file, or boot media.
The warm path keeps its original vector installation before MMU enable.
"""
import json
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

from board_entry_memory.check import need, sealed
from m1 import diagnostic
from source_checks import compile as source, compare
from source_checks.compare import TEXT, EXEC, FIRST, word
from source_checks.macho import Image
from . import transition as reference

PAC_FILE = "osfmk/arm64/pac_asm.h"
PAC_SHA = "4ecb16d26b70cf4d8b10df5ee3e3e8714fe68f8cbf2b506bae7971af7c7e8c4e"
COMMON = "\ncommon_start:\n"
WARM = "\nLtrampoline:\n"
LIMITS = """
#if !defined(ARM64_BOARD_CONFIG_BCM2837) || !HAS_NATIVE_PAC || !HAS_APPLE_PAC || VMAPPLE || KASAN
#error "Cold observer requires the reviewed native BCM2837 profile"
#endif
#if defined(KERNEL_INTEGRITY_KTRR) || defined(KERNEL_INTEGRITY_CTRR) || defined(KERNEL_INTEGRITY_PV_CTRR) || __ARM_KERNEL_PROTECT__
#error "No review of protected register or alternate vector paths"
#endif
#if PGBYTES != 4096
#error "Cold observer requires the 4 KiB bootstrap"
#endif
"""
SWITCH = """
    // Cold only. Both physical addresses still have identity mappings.
    sub x0, x22, x23
    msr SPSel, #1
    add sp, sp, x0
    msr SPSel, #0
    add sp, sp, x0
    adrp x0, EXT(ExceptionVectorsBase)@page
    add x0, x0, EXT(ExceptionVectorsBase)@pageoff
    add x0, x0, x22
    sub x0, x0, x23
    MSR_VBAR_EL1_X0
    isb
"""


def staged(raw):
    """Derive a new start.s in memory. Preserve the existing policy setup."""
    need(source.digest(raw) == diagnostic.START_SHA, "pinned start.s required")
    text = diagnostic.cold_probe(raw.decode())
    prefix, tail = text.split(diagnostic.FIRST)
    cold, common = tail.split(COMMON)
    common, trampoline = common.split(WARM)
    add = next(line for line in cold.splitlines(keepends=True)
               if "x0, x0, x22" in line and "// Convert to KVA" in line)
    pair = add+"\tsub\t\tx0, x0, x23\n"
    need(cold.count(pair) == 2 and cold.count("mov\t\tsp, x0") == 2, "stack conversion sites")
    cold = cold.replace(pair, "")
    vector = "\t// Set up the exception vectors\n"
    final = "\t// Set KVA of boot args as first arg\n"
    need(common.count(vector) == common.count(final) == common.count(diagnostic.VECTOR) == 1
         and common.index("MSR_SCTLR_EL1_X0") < common.index("cbnz\tx21, Ltrampoline")
         < common.index(final), "common cold return")
    common = common.replace(vector, "\tcbz x21, Lopd_keep_identity_vector\n"+vector)
    common = common.replace(diagnostic.VECTOR, diagnostic.VECTOR+"Lopd_keep_identity_vector:\n")
    common = common.replace(final, SWITCH+final)
    return prefix+LIMITS+diagnostic.FIRST+cold+COMMON+common+WARM+trampoline


def fragment(text, preamble, guarded):
    """Select the identical cold-to-RET range for the control and staged sources."""
    macros = '#include <arm64/pac_asm.h>\n'
    for name in ("MSR_TTBR1_EL1_X0", "MSR_SCTLR_EL1_X0"):
        macros += source.region(text, ".macro "+name+"\n", ".endmacro")
    pos = preamble.index(".macro MSR_VBAR_EL1_X0")
    head = preamble[:pos]+macros+preamble[pos:]
    begin = ".macro create_l1_table_entry\n"
    body = source.region(text, begin, WARM)
    need((LIMITS in body) == guarded, "profile guard location")
    return head.split(begin)[0]+body


def deps(work, name):
    entries = shlex.split((work/(name+".d")).read_text().replace("\\\n", " "))[2:]
    return {(work/path).resolve() for path in entries}


def objects(work):
    xnu = source.M1
    abi, probe, original = source.build(xnu, work, True)
    compare.inspect_object(abi, probe, original, True)
    sealed(xnu/PAC_FILE, PAC_SHA)
    raw = sealed(xnu/source.SOURCES[0], diagnostic.START_SHA)
    preamble = (work/"cold.S").read_text()
    options = source.compiler_options(xnu, work, True, abi["link"])
    built = []
    for name, text in (("normal", raw.decode()), ("staged", staged(raw))):
        (work/(name+".S")).write_text(fragment(text, preamble, name == "staged"))
        subprocess.run([*options, "-DASSEMBLER", "-D__ASSEMBLER__", "-MD", "-MF", name+".d",
                        "-c", name+".S", "-o", name+".o"], cwd=work, check=True, timeout=20,
                       env=dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=str(work), HOME=str(work)))
        need(deps(work, name) == deps(work, "cold") | {xnu/PAC_FILE}, "assembler dependencies")
        built.append(Image((work/(name+".o")).read_bytes()))
    return built


def linked_kernel(build, obj):
    path, sha = reference.KERNELS[build]
    symbols = {FIRST, "__start", "_excepstack", "_intstack", "common_start"}
    symbols.update(name for kind, name in obj.text_relocs().values())
    return Image(sealed(path, sha), symbols)


def resolve(obj, syms):
    body = bytearray(obj.read(TEXT))
    need(obj.symbols["__start"] == 0 and obj.symbols[FIRST] == 4 and word(body, 0) == 0x14000001,
         "local start trampoline")
    struct.pack_into("<I", body, 0, compare.branch(syms["__start"], syms[FIRST], False))
    for pos, (kind, name) in obj.text_relocs().items():
        pc = syms[FIRST]+pos-4
        addr, op = syms[name], word(body, pos)
        reg = op & 31
        if kind == 2:
            need(name == "_set_mmu_ttb" and op == 0x94000000, "TTBR0 helper relocation")
            value = compare.branch(pc, addr)
        elif kind == 3:
            need(op == 0x90000000 | reg, "ADRP operand")
            value = compare.adrp(pc, addr, reg)
        else:
            need(kind == 4 and op == 0x91000000 | (reg << 5) | reg, "page-offset ADD")
            value = op | (addr & 4095) << 10
        struct.pack_into("<I", body, pos, value)
    return bytes(body)


def control(obj, link):
    syms = link.symbols
    code = resolve(obj, syms)
    actual = link.read(EXEC, syms["__start"], 4) + link.read(EXEC, syms[FIRST], len(code)-4)
    need(len(code) == 1020 and len(obj.text_relocs()) == 18, "control geometry")
    need(syms["common_start"] == syms[FIRST]+obj.symbols["common_start"]-4, "common start")
    for i in range(0, len(code), 4):
        need(word(code, i) == word(actual, i), f"linked cold code at {i:#x}")
    return source.digest(code)


# Offsets in the unrelocated objects. Keep the shared code byte-exact
# including the warm VBAR write and the original PAC/SCTLR sequence.
PRESERVED = ((0x08, 0x20, 0x04), (0x20, 0x44, 0x20), (0x4c, 0x5c, 0x44),
             (0x64, 0x2e0, 0x54), (0x2e0, 0x2f4, 0x2d4), (0x2f4, 0x3ec, 0x2e8),
             (0x3f0, 0x3fc, 0x410))
STAGED_SHA = "a4aac85dfad6c69e51d4581fb3ddb88092cab6ec692e018aa6d4e42a956ecd41"


def verify_objects(normal, trial):
    old, new = normal.read(TEXT), trial.read(TEXT)
    old_relocs, new_relocs = normal.text_relocs(), trial.text_relocs()
    need(len(old) == 1020 and len(new) == 1052, "cold object length")
    expected = {}
    for start, end, at in PRESERVED:
        need(old[start:end] == new[at:at+end-start], "cold fragment divergence")
        expected.update({pos-start+at: item for pos, item in old_relocs.items() if start <= pos < end})
    expected.update({0x3f8: (3, "_ExceptionVectorsBase"), 0x3fc: (4, "_ExceptionVectorsBase")})
    need(new_relocs == expected and len(expected) == 20, "cold relocation consistency")
    need(word(new, 0x1c) == word(new, 0x40c) == 0xd5033fdf
         and word(new, 0x2d0) == 0xb40000d5 and word(new, 0x3e0) == 0xb50001f5
         and new[0x3e4:0x3f8] == compare.words(0xcb1702c0, 0xd50041bf, 0x8b2063ff, 0xd50040bf, 0x8b2063ff)
         and new[0x3f8:0x40c] == old[0x2e0:0x2f4], "stack or vector transition")
    need(source.digest(new) == STAGED_SHA, "unexpected staged object bytes")
    return dict(text_sha256=STAGED_SHA, bytes=len(new), relocations=len(expected),
                preserved_bytes=sum(end-start for start, end, _ in PRESERVED),
                policy_and_enable_bytes=0x3ec-0x2f4, full_link=False, warm_path_exercised=False,
                hardware_approved=False, physical_handoff="HOLD")


def review(normal, trial):
    result = verify_objects(normal, trial)
    records = {}
    for profile, (_, digest) in reference.KERNELS.items():
        link = linked_kernel(profile, normal)
        records[profile] = dict(standalone_sha256=digest, original_range_sha256=control(normal, link),
                                original_bytes=len(normal.read(TEXT)), original_relocations=18)
    return dict(controls=records, experiment=result, base_start_sha256=diagnostic.START_SHA,
                staged_start_sha256=source.digest(staged(sealed(source.M1/source.SOURCES[0],
                                                               diagnostic.START_SHA)).encode()))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        print(json.dumps(review(*objects(Path(scratch))), sort_keys=True, indent=2))
