"""Verify all 263 instructions at the actual addresses of an unstripped link."""
from struct import pack_into, unpack_from

from m1.diagnostic import need, sha
from source_checks.macho import Image
from .cold_source import STAGED_SHA

FIRST = "_start_first_cpu"
EXEC = "__TEXT_EXEC", "__text"
PAGES = {0x10: "_LowExceptionVectorBase", 0x2c: "_bootstrap_pagetables",
         0x3c: "_excepstack_top", 0x4c: "_intstack_top", 0x5c: "_arm_init",
         0x88: "__mh_execute_header", 0x2c0: "_cpu_ttep", 0x2d4: "_ExceptionVectorsBase",
         0x2e8: "_native_pac_keys", 0x3f8: "_ExceptionVectorsBase"}
SYMBOLS = {FIRST, "__start", "common_start", "_set_mmu_ttb", *PAGES.values()}


def signed(field, bits):
    sign = 1 << (bits-1)
    return (field ^ sign)-sign


def normalize(code, syms):
    """Decode actual targets before removing immediates. Never modify an input image."""
    need(len(code) == 1052 and syms["common_start"] == syms[FIRST]+0x22c, "cold range")
    body = bytearray(code)

    def word(offset):
        return unpack_from("<I", code, offset)[0]

    for offset, origin, dest, opcode in (
            (0, syms["__start"], syms[FIRST], 0x14000000),
            (0x24c, syms[FIRST]+0x248, syms["_set_mmu_ttb"], 0x94000000)):
        inst = word(offset)
        need(inst & 0xfc000000 == opcode and
             origin + 4*signed(inst & 0x3ffffff, 26) == dest, "cold branch target")
        pack_into("<I", body, offset, opcode | int(offset == 0))
    for pos, name in PAGES.items():
        pc = syms[FIRST]+pos-4
        inst = word(pos)
        reg = inst & 31
        delta = ((inst >> 5 & 0x7ffff) << 2) | (inst >> 29 & 3)
        addr = (pc & ~4095) + (signed(delta, 21) << 12)
        need(inst & 0x9f000000 == 0x90000000, "cold ADRP")
        pack_into("<I", body, pos, 0x90000000 | reg)
        if name != "_bootstrap_pagetables":
            add = word(pos+4)
            base = 0x91000000 | (reg << 5) | reg
            need(add & ~0x3ffc00 == base, "cold ADD")
            addr += add >> 10 & 4095
            pack_into("<I", body, pos+4, base)
        need(addr == syms[name], "cold page target " + name)
    need(sha(body) == STAGED_SHA, "cold instruction mismatch")
    return dict(bytes=len(body), relocations=20, linked_sha256=sha(code),
                text_sha256=STAGED_SHA, runtime_checked=False)


def audit(raw):
    image = Image(raw, SYMBOLS)
    entry = image.read(EXEC, image.symbols["__start"], 4)
    code = image.read(EXEC, image.symbols[FIRST], 1048)
    return normalize(entry+code, image.symbols)
