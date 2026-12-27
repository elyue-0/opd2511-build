"""Single-instruction AArch64 EL0 evidence for a stopped single-CPU ArmVirt VM.

The caller owns the guest and the entry breakpoint. The only execution command
here steps one already-mapped, known MOV X0, SP. No code or state injection.
The low-level record says nothing about a process, boot or trust decision.
"""
from hashlib import sha256
import re

FIELDS = ("pc", "sp", "x0", "cpsr", "TCR_EL1", "TTBR0_EL1", "SCTLR", "TPIDR_EL1")
HMP = {"PC": "pc", "SP": "sp", "X00": "x0", "PSTATE": "cpsr"}
RAM = 0x40000000
MASK = 0x0000fffffffff000
N = 64
MOV = 0x910003e0


def require(ok, why):
    if not ok:
        raise ValueError("EL0: " + why)


def sample(g, q):
    require(q.call("query-status")["running"] is False, "guest running")
    regs = {name: g.read(name) for name in FIELDS}
    info = q.call("human-monitor-command", **{"command-line": "info registers"})
    for label, name in HMP.items():
        digits = 8 if label == "PSTATE" else 16
        values = re.findall(r"\b" + label + r"=([0-9a-fA-F]{" + str(digits) + r"})\b", info)
        require(len(values) == 1 and regs[name] == int(values[0], 16), "HMP disagrees on " + name)
    return regs


def start(before, pc, thread):
    require(before["cpsr"] & 31 == 0, "expected AArch64 EL0t")
    require(before["pc"] == pc and 4096 <= pc < 1 << 47 and pc % 4 == 0
            and pc % 4096 + N <= 4096, "entry VA")
    require(before["TPIDR_EL1"] == thread and thread != 0, "wrong thread")
    sp = before["sp"]
    require(4096 <= sp < 1 << 47 and sp % 16 == 0 and sp >> 12 != pc >> 12,
            "user SP")
    require(before["x0"] != sp, "MOV effect would be ambiguous")
    # 4 KiB granule, T0SZ 17, IPS 40, hierarchical permissions active,
    # no EPD0 or LPA2. Restrict TTBR0 to the aligned roots used in this lab.
    tcr = before["TCR_EL1"]
    require(before["SCTLR"] & 1 and tcr & 63 == 17 and (tcr >> 32) & 7 == 2
            and not tcr & ((1 << 59) | (1 << 41) | (3 << 14) | (1 << 7))
            and not before["TTBR0_EL1"] & 0xffe, "translation format")


def walk(before, limit, fetch):
    """Support only a four-level table chain to an EL0 read-only executable page."""
    require(limit in (RAM + (64 << 20), RAM + (4 << 30)), "RAM profile")
    pc = before["pc"]
    page = before["TTBR0_EL1"] & MASK
    seen = set()
    for shift in (39, 30, 21, 12):
        require(RAM <= page <= limit - 4096 and page not in seen, "table PA")
        seen.add(page)
        addr = page + 8 * ((pc >> shift) & 511)
        desc = fetch(addr)
        require(type(desc) is int and 0 <= desc < 1 << 64 and desc & 3 == 3, "not table/page")
        page = desc & MASK
        if shift != 12:
            require(not desc & (3 << 60), "no user execute through table")
        else:
            require(desc & (1 << 10) and (desc >> 6) & 3 == 3 and not desc & (1 << 54),
                    "expected AF and EL0 RX")
    require(RAM <= page <= limit - 4096 and page not in seen, "code PA")
    return page + pc % 4096


def replay(row, pc, thread, digest, limit):
    """Recompute the translation and instruction effect from a sealed record.

    Digest provenance and the archived record's integrity belong to the caller.
    """
    before, after = row["before"], row["after"]
    for regs in (before, after):
        require(set(regs) == set(FIELDS) and all(type(v) is int and 0 <= v < 1 << 64
                                                  for v in regs.values()), "register set")
    start(before, pc, thread)
    path = row["descriptors"]
    require(len(path) == 4, "translation depth")
    it = iter(path)

    def fetch(addr):
        saved, desc = next(it)
        require(saved == addr, "translation slot")
        return desc

    require(walk(before, limit, fetch) == row["pa"], "translation target")
    require(row["va_sha256"] == row["pa_sha256"] == digest and row["first"] == MOV,
            "unreviewed entry")
    require(after == dict(before, pc=pc + 4, x0=before["sp"]), "unexpected step")


def capture(g, q, phys, pc, thread, digest, limit):
    """Use GDB RSP and QMP pmemsave independently. Keep no guest text bytes."""
    before = sample(g, q)
    start(before, pc, thread)
    path = []

    def fetch(addr):
        raw = phys(addr, 8)
        require(len(raw) == 8, "short descriptor")
        value = int.from_bytes(raw, "little")
        path.append([addr, value])
        return value

    pa = walk(before, limit, fetch)
    physical = phys(pa, N)
    virtual = g.memory(pc, N)
    require(len(virtual) == N and physical == virtual, "VA and PA disagree")
    first = int.from_bytes(virtual[:4], "little")
    require(first == MOV and sha256(virtual).hexdigest() == digest, "unreviewed entry")
    g.step()
    row = dict(before=before, after=sample(g, q), descriptors=path, pa=pa, first=first,
               va_sha256=sha256(virtual).hexdigest(), pa_sha256=sha256(physical).hexdigest())
    replay(row, pc, thread, digest, limit)
    return row
