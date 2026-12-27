"""Test a staged vector/stack transition on TCG, with no kernel in the guest."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from . import transition as original
from .transition import digest, faults, mem, need, sparse, tcg

SOURCE = Path(__file__).with_suffix(".S")
PROGRAM = "affab329a3cf2fd6d97d78902181caf697d7bfa5388d7d568c8187200744c210"
SERVICE = 0xd4000a21
SYNDROME = 0x56000051
DONE = 0x23c
RECORD = 0x2000
STAGES = range(1, 9)
NAMES = ("stage", "caller_top", "handler_sp", "handler_pc", "elr", "esr", "spsr", "sctlr", "vbar",
         "sp_el0", "ttbr0", "ttbr1", "tcr", "returned", "reserved1", "reserved2")


def build(work):
    obj = work/"probe.o"
    subprocess.run(["clang-22", "-target", "arm64e-apple-macos13", "-c", SOURCE, "-o", obj],
                   check=True, timeout=30)
    data = obj.read_bytes()
    need(struct.unpack_from("<4I", data) == (0xfeedfacf, 0x100000c, 0x80000002, 1)
         and struct.unpack_from("<II", data, 32) == (0x19, 152), "arm64e object")
    text, seg, start, size, off, align, rel, count = struct.unpack_from("<16s16sQQ4I", data, 32+72)
    need(text.rstrip(b"\0") == b"__text" and seg.rstrip(b"\0") == b"__TEXT"
         and start == rel == count == 0 and align == 12 and off+size <= len(data),
         "relocation-free text")
    program = data[off:off+size]
    need(digest(program) == PROGRAM, "probe instruction drift")
    return program


def layout(folder, label):
    profiles = json.loads(mem.sealed(folder/"profiles.json", original.REPORT_SHA))
    report = profiles[label]
    observed = folder/"batch1"/label
    regs = json.loads(mem.sealed(observed/"registers.json", original.REGISTERS[label]))
    table = mem.sealed(observed/"tables.bin", report["tables_sha256"])
    build_name, which = label.split("-")
    base = original.BASES[which]
    stage = regs["arm_init"]
    r = dict(pa=base+mem.PREFIX, root=stage["TTBR0_EL1"])
    need(report["kernel_sha256"] == original.KERNELS[build_name][1]
         and stage["SCTLR"] == original.SCTLR and stage["TTBR1_EL1"] == r["root"]+mem.PAGE
         and table == sparse.tables(r), "source profile")
    areas = report["aliases"]
    for item in areas.values():
        need(item["pa"]-r["pa"] == item["kva"]-mem.LINK, "alias delta")
    ex, irq = areas["_excepstack"], areas["_intstack"]
    low, high = areas["low"], areas["high"]
    need(ex["kva"]+ex["size"] == stage["SP_EL1"] and irq["kva"]+irq["size"] == stage["sp"]
         and high["kva"] == stage["VBAR"] and low["pa"] == regs["low"]["VBAR"], "stack or vector layout")
    return r | dict(table=table, low=low["pa"], high=high["kva"], exception=ex["pa"]+ex["size"],
                    interrupt=irq["pa"]+irq["size"], bias=mem.LINK-r["pa"], tcr=stage["TCR_EL1"])


def payload(info, program):
    # All code comes from this small probe. The only imported binary data
    # is the exact descriptor set written by the original TCG guest.
    need(digest(program) == PROGRAM, "probe digest")
    pa = info["pa"]
    blob = bytearray(6 << 20)
    last = 0
    pieces = [(0, program[:4096]), (info["root"]-pa, info["table"]),
              (info["low"]-pa, program[4096:]), (info["high"]-mem.LINK, program[4096:])]
    for off, data in sorted(pieces):
        need(last <= off < off+len(data) <= len(blob) and not off % 4096, "fixture layout")
        need(off+len(data) <= RECORD or off >= RECORD+4096, "record area")
        last = off+len(data)
        blob[off:last] = data
    struct.pack_into("<9Q", blob, 8, info["low"], info["high"], info["exception"], info["interrupt"],
                     info["bias"], info["root"], info["tcr"], original.SCTLR, pa+RECORD)
    return blob


def expected(info, program):
    svcs = [at for at in range(0, DONE, 4) if struct.unpack_from("<I", program, at)[0] == SERVICE]
    need(len(svcs) == 8, "SVC count")
    for n, site in zip(STAGES, svcs, strict=True):
        exception = info["exception"]+(info["bias"] if n >= 5 else 0)
        interrupt = info["interrupt"]+(info["bias"] if n >= 6 else 0)
        mode_h = n in (1, 5)
        table = info["low"] if n < 7 else info["high"]
        caller = info["pa"] if n < 8 else mem.LINK
        root = info["root"]
        yield dict(stage=n, caller_top=exception if mode_h else interrupt,
                   handler_sp=exception-(32 if mode_h else 16), handler_pc=table+2048,
                   elr=caller+site+4, esr=SYNDROME, spsr=0x3c5 if mode_h else 0x3c4,
                   sctlr=original.SCTLR if n >= 4 else 0xc50838, vbar=table,
                   sp_el0=0 if n == 1 else interrupt if mode_h else interrupt-16,
                   ttbr0=root if n >= 3 else 0, ttbr1=root+mem.PAGE if n >= 3 else 0,
                   tcr=info["tcr"] if n >= 3 else 0, returned=n, reserved1=0, reserved2=0)


def assess(info, program, records, observations):
    need(len(records) == 8*128 and len(observations) == 8, "case length")
    for row, data, seen in zip(expected(info, program), struct.iter_unpack("<16Q", records),
                               observations, strict=True):
        actual = dict(zip(NAMES, data, strict=True))
        actual["spsr"] &= 0x3cf
        for k in NAMES:
            need(row[k] == actual[k], "guest record "+k)
        mode_h = row["spsr"] & 1
        need(seen == dict(entry=row["vbar"]+(512 if mode_h else 0), sp=row["handler_sp"]+16,
                          esr=SYNDROME, sctlr=row["sctlr"], handler=row["handler_pc"],
                          resume=row["elr"], resumed_sp=row["caller_top"]-16, mode=row["spsr"]),
             "independent exception observation")


def capture(path, info, program):
    path.mkdir()
    blob = payload(info, program)
    observations = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d/"payload.bin").write_bytes(blob)
        with faults.guest(d, path, command=original.command(info)) as (q, g):
            need(g.read("pc") == info["pa"] and not q.call("query-kvm")["enabled"]
                 and q.call("query-memory-size-summary") == {"base-memory": sparse.profile(info).dram,
                                                             "plugged-memory": 0}, "machine")
            for row in expected(info, program):
                g.until(row["vbar"]+(512 if row["spsr"] & 1 else 0))
                sample = dict(entry=g.read("pc"), sp=g.read("sp"), esr=g.read("ESR_EL1"),
                              sctlr=g.read("SCTLR"))
                # Always leave the vector and check the caller before arming
                # the next breakpoint, even when it uses the same slot.
                g.step()
                sample["handler"] = g.read("pc")
                need(sample["handler"] == row["handler_pc"], "vector branch")
                g.until(row["elr"])
                sample.update(resume=g.read("pc"), resumed_sp=g.read("sp"), mode=g.read("cpsr") & 0x3cf)
                observations.append(sample)
            g.until(mem.LINK+DONE)
            records = tcg.dump(q, path/"records.bin", info["pa"]+RECORD, 8*128)
            need(tcg.dump(q, d/"roots", info["root"], mem.BOOT_TABLES) == info["table"],
                 "table change")
            assess(info, program, records, observations)
    tcg.probe.emit(path/"stops.json", observations)


def review(inputs, folder, run=False):
    if run:
        sparse.budget()
        need(digest(original.QEMU.read_bytes()) == original.QEMU_SHA, "TCG binary")
        folder.mkdir()
        with tempfile.TemporaryDirectory() as tmp:
            (folder/"probe.bin").write_bytes(build(Path(tmp)))
    program = mem.sealed(folder/"probe.bin", PROGRAM)
    cases = {}
    for label in original.REGISTERS:
        info = layout(inputs, label)
        dest = folder/label
        if run:
            capture(dest, info, program)
        need((dest/"tcg.log").read_bytes() == b"", "TCG diagnostics")
        records = (dest/"records.bin").read_bytes()
        stops = (dest/"stops.json").read_bytes()
        assess(info, program, records, json.loads(stops))
        cases[label] = dict(table_sha256=digest(info["table"]), records_sha256=digest(records),
                            stops_sha256=digest(stops), confirmed_returns=8)
    if run:
        tcg.probe.emit(folder/"budget.json", sparse.budget())
    sparse.budget_check(json.loads((folder/"budget.json").read_bytes()))
    return dict(cases=cases, program_sha256=PROGRAM, profile_sha256=original.REPORT_SHA,
                runtime="diskless TCG EL1, synthetic synchronous exception handler",
                xnu_executed=False, physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("inputs", type=Path, help="directory containing profiles.json and batch1/")
    cli.add_argument("folder", type=Path, help="separate directory for the independent exception cases")
    cli.add_argument("--capture", action="store_true")
    args = cli.parse_args()
    print(json.dumps(review(args.inputs.resolve(), args.folder.resolve(), args.capture), indent=2, sort_keys=True))
