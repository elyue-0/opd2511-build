"""Read-only PID 1 SIGKILL diagnostics for the pinned recovery ArmVirt fileset.

The caller limits this observer to the compressed recovery profile in
platform_lab.root_follow and supplies either advance.Walk or verify_advance.Saved.
No debugger writes, arbitrary string traversal or process memory reads.
"""
from hashlib import sha256
from typing import NamedTuple
import re
import struct

# Addresses in the 8b7da3bc... fileset, before the first instruction of _panic.
PANIC = 0xfffffff00c2027e4
RETURN = 0xfffffff00c26e200
FORMAT = 0xfffffff0070f4512
FMT = b"unexpected SIGKILL of %s %s with reason -- namespace %d code 0x%llx description %.800s\0"
CS_KILLED = 0xfffffff0070f4506
EMPTY = 0xfffffff00705acd0
NONE = 0xfffffff0070decbf
# Includes the CS_KILLED selector, both os_reason loads, conditional fallback
# for the description, stores to SP + [0,40), format materialization, and BL.
CALLSITE_SHA256 = "f89671ab714449a652abc5bc9b915b9ccbba9c2e4449d2d490cae317fc520801"
CALLSITE_BYTES = 0x48


class Site(NamedTuple):
    panic: int
    resume: int
    fmt: int
    killed: int
    empty: int
    none: int
    code: str


HISTORY = Site(PANIC, RETURN, FORMAT, CS_KILLED, EMPTY, NONE, CALLSITE_SHA256)
# Same five stack arguments, selector registers, and os_reason layout.
# Code and literal addresses are pinned independently for the strict run.
STRICT = Site(0xfffffff00c200c6c, 0xfffffff00c26c65c, 0xfffffff0070f48a8,
              0xfffffff0070f489c, 0xfffffff00705ac80, 0xfffffff0070def5d,
              '1d1b0f8a0cae8f109b8b72e7183acd59a970432b6ff761cc72601cdbf229572f')


# The cold build has separate code sites. Its literal addresses and final
# 72 callsite bytes are identical to the first strict build.
DELAYED = Site(0xfffffff00c200c8c, 0xfffffff00c26c67c, STRICT.fmt,
               STRICT.killed, STRICT.empty, STRICT.none, STRICT.code)


def require(ok, why):
    if not ok:
        raise ValueError("PID 1 panic: " + why)


def kernel_range(addr, size, alignment=1):
    return (type(addr) is int and 0xffffff8000000000 <= addr <= (1 << 64) - size
            and addr % alignment == 0)


def context(regs, symbols, site=HISTORY):
    keys = ("pc", "x30", "x0", "cpsr", "sp", "x20", "x21", "x22")
    require(all(type(regs.get(k)) is int for k in keys), "missing register")
    require(regs["pc"] == symbols.get("_panic") == site.panic and
            regs["x30"] == site.resume and regs["x0"] == site.fmt, "unexpected panic site")
    require(regs["cpsr"] & 31 in (4, 5) and kernel_range(regs["sp"], 40, 16), "EL1 stack")
    require(kernel_range(regs["x20"], 48, 8), "reason address")
    require(kernel_range(regs["x22"], 1) and
            (not regs["x21"] or kernel_range(regs["x21"], 1)), "string pointer class")


def decode(regs, slots, site=HISTORY):
    name, flag, namespace, code, description = slots
    require(name == regs["x22"] and description == (regs["x21"] or site.none), "string selectors")
    require(flag in (site.killed, site.empty), "CS_KILLED selector")
    # LDR W11 zero-extends the value stored in the 8-byte Darwin va_arg slot.
    require(namespace < 1 << 32, "namespace not zero extended")
    # bsd/sys/reason.h. Preserve unrecognized numbers without inventing names.
    return dict(namespace=namespace, code=code,
                namespace_name="OS_REASON_EXEC" if namespace == 9 else None,
                code_name={(9, 8): "EXEC_EXIT_REASON_SECURITY_POLICY",
                           (9, 1): "EXEC_EXIT_REASON_BAD_MACHO"}.get((namespace,code)),
                cs_killed_marker=flag == site.killed, description_present=bool(regs["x21"]))


def verify_code(code, fmt, site=HISTORY):
    require(len(code) == CALLSITE_BYTES and site in (HISTORY, STRICT, DELAYED) and sha256(code).hexdigest() == site.code,
            "unreviewed vararg setup")
    require(fmt == FMT, "format drift")


def observe(mem, regs, symbols, site=HISTORY):
    """Cross-check panic's five stack arguments with live EL1 state.

    X20 is the kernel os_reason pointer at this one known call. Read only
    osr_namespace (u32) and osr_code (u64) from it, skipping padding.
    """
    context(regs, symbols, site)
    verify_code(mem.read(site.resume - CALLSITE_BYTES, CALLSITE_BYTES, "pid1.callsite"),
                mem.read(site.fmt, len(FMT), "pid1.format"), site)
    args = mem.read(regs["sp"], 40, "pid1.arguments")
    require(len(args) == 40, "short varargs")
    result = decode(regs, struct.unpack("<5Q", args), site)
    require(mem.read(regs["x20"] + 32, 4, "pid1.namespace") == args[16:20] and
            mem.read(regs["x20"] + 40, 8, "pid1.code") == args[24:32],
            "os_reason and stack disagree")
    return dict(result, evidence="EL1_stack_and_os_reason")


def from_hmp(hmp, regs, symbols, site=HISTORY):
    """Recover source registers retained at the branch, never claim a stack read.

    Use only with this fileset after verify_code() on the pinned kernel and
    after checking the live caller and format. HMP also supplies a second
    source for all registers used to locate the reason object.
    """
    context(regs, symbols, site)

    def value(label, width=16):
        values = re.findall(r"\b" + label + r"=([0-9a-fA-F]{" + str(width) + r"})\b", hmp)
        require(len(values) == 1, "HMP register " + label)
        return int(values[0], 16)

    for key in ("pc", "sp", "x0", "x20", "x21", "x22", "x24", "x25", "x26", "x30"):
        label = "X00" if key == "x0" else key.upper()
        require(value(label) == regs.get(key), "HMP drift " + label)
    require(value("PSTATE", 8) == regs["cpsr"], "HMP PSTATE")
    result = decode(regs, (regs["x22"], value("X08"), value("X11"), value("X09"), value("X10")), site)
    return dict(result, evidence="HMP_source_registers")
