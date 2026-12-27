"""Check that altered in-memory inputs fail, without running QEMU or rewriting evidence."""
import copy
from pathlib import Path
import struct
import sys

from run import evidence, verify


def exercise(path, trial):
    syms, raw, trace, regs, meta = evidence(path, trial)
    verify(syms, raw, trace, regs, meta)
    rejected = []

    def reject(name, data=raw, log=trace, registers=regs, qmp=meta):
        try:
            verify(syms, data, log, registers, qmp)
        except ValueError:
            rejected.append(name)
            return
        raise AssertionError("accepted " + name)

    def alter(name, word, value):
        data = bytearray(raw)
        struct.pack_into("<Q", data, 8*word, value)
        reject(name, data=data)

    alter("bad frequency", 4, 62500000)
    alter("missing group", 9, 0)
    alter("zero IRQs", 11, 0)
    for i, (name, col, val) in enumerate([
        ("CPU unmasked", 4, 0x340), ("PPI enabled", 6, 1 << 27),
        ("masked timer pending", 7, 1 << 27), ("open already taken", 9, 4)
    ]):
        alter(name, 16+24*i+col, val)
    alter("early release", 16+3, 0)
    alter("wrong IAR", 16+12, 26)
    alter("no active IRQ", 16+13, 0)
    alter("stuck active", 16+20, 1 << 27)
    alter("bad ELR", 16+17, syms["parked"])
    alter("early delivery", 16+3*24+11, 0)
    alter("rate drift", 16+23, 17000)
    reject("wrong GIC line", log=trace.replace("interrupt 27", "interrupt 26", 1))
    reject("missing ERET", log=trace.replace("Exception return", "missing", 1))
    for key, value in [("final", {"icount": 0}), ("block", [{}]), ("cpus", [])]:
        qmp = copy.deepcopy(meta)
        qmp[key] = value
        reject(key, qmp=qmp)
    print(f"trial{trial} verified, {len(rejected)} altered inputs rejected")


if __name__ == "__main__":
    for n in (1, 2):
        exercise(Path(sys.argv[1]), n)
