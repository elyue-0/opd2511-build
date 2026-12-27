"""Derive the single reviewed cold-entry source in memory on either build host."""
from m1.diagnostic import need
from m1 import diagnostic

FILE = "osfmk/arm64/start.s"
SOURCE_SHA = "a4fd24a196ea9919cde7e0c88305c51de42823d39804102cbc7b1f58eafdb02a"
STAGED_SHA = "a4aac85dfad6c69e51d4581fb3ddb88092cab6ec692e018aa6d4e42a956ecd41"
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
    need(diagnostic.sha(raw) == diagnostic.START_SHA, "pinned start.s required")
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
    derived = prefix+LIMITS+diagnostic.FIRST+cold+COMMON+common+WARM+trampoline
    need(diagnostic.sha(derived.encode()) == SOURCE_SHA, "unexpected cold source")
    return derived
