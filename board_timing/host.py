"""Compile only XNU and ArmCpu property-reading code, never the GIC I/O path."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from physical.check import need

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"board"))
import audit
from pe_probe import compile_pe

DERIVED = audit.WORKSPACE/"m1-work/check4"


@contextmanager
def readers():
    dt, _, _ = audit.sources(audit.WORKSPACE, DERIVED)
    with TemporaryDirectory(dir=HERE) as name, patch.dict(os.environ, TMPDIR=name):
        tmp = Path(name)
        pe = compile_pe(DERIVED/"xnu/pexpert", tmp)
        lines = (DERIVED/"ArmCpu/ArmCpu.cpp").read_text().splitlines(keepends=True)
        for key, spans in {
            "constants": [(161, 161), (217, 217)],
            "cpu_id": [(510, 516)],
            "ranges": [(539, 548), (550, 554), (557, 566)],
            "affinity": [(614, 614)],
            "interrupt_if": [(1323, 1323)],
        }.items():
            (tmp/(key+".inc")).write_text("".join(
                f'#line {a} "ArmCpu.cpp"\n'+"".join(lines[a-1:b]) for a, b in spans))
        flags = ["-I", name, "-O1", "-Werror", "-fsanitize=undefined",
                 "-fno-sanitize-recover=all"]
        obj, exe = tmp/"reader.o", tmp/"reader"
        subprocess.run(["clang-22", "-std=gnu11", *flags, "-c", HERE/"reader.c", "-o", obj],
                       check=True, timeout=30)
        subprocess.run(["clang++-22", "-std=c++17", *flags, HERE/"armcpu.cpp", obj, "-o", exe],
                       check=True, timeout=30)
        yield dt, pe, exe


def clocks(pe, blob, target, *, missing_bus=False):
    proc = subprocess.run([pe, str(target), str(len(blob))], input=blob,
                          capture_output=True, timeout=5)
    if missing_bus:
        reason = proc.stderr.decode().splitlines()
        need(proc.returncode != 0 and not proc.stdout and reason and re.fullmatch(
            r"pe_identify_machine.c:198:\d+: runtime error: division by zero\s*", reason[0]),
            "expected exact PE divide-by-zero diagnostic")
        return reason[0].strip()
    proc.check_returncode()
    need(not proc.stderr, "unexpected PE diagnostic")
    return list(map(int, proc.stdout.split()))


def read_props(exe, blob, mpidr, *, reject=0):
    proc = subprocess.run([exe, str(mpidr)], input=blob, capture_output=True, timeout=5)
    need(proc.returncode == reject and not proc.stderr,
         f"property probe exit {proc.returncode}, expected {reject}: {proc.stderr!r}")
    if reject:
        return
    fields = list(map(int, proc.stdout.split()))
    cpu, hz, pic, timer, gd, gs, rd, rs, stride, armed, aff, ppi, enable = fields
    need(cpu == armed == aff == 0 and pic == timer == 0 and hz == 19_200_000 and
         ppi == 27 and enable == (1 << ppi) | 1, "CPU, PE legacy path or PPI mismatch")
    return dict(reg=[[gd, gs], [rd, rs]], stride=stride, affinity=aff, counter_hz=hz,
                virtual_intid=ppi, enable_mask=enable, legacy_master=bool(pic),
                legacy_timer=bool(timer))
