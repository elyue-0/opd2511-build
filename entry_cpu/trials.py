"""Isolated EL1 unit test of the linked return instructions and vector table.

The test supplies synthetic X0, SPSel and DAIF, with no firmware, XNU, disk
or device connection. SVC test endpoints are outside the extracted bytes.
"""
import argparse
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

from board_entry_memory import prelog
from entry_board import labels
from entry_board.reproduce import REL
from entry_cpu.audit import VECTORS, audit_kernel, paths, pe, review, sha, need
from entry_telemetry.tcg import RSP, probe

BASES = {"Board":0x40200000, "Qemu":0x41000000}
REGISTERS = ("pc", "sp", "cpsr", "x0", "x9", "x10", "x19", "x20", "VBAR",
             "SCTLR", "ESR_EL1", "ELR_EL1", "SPSR_EL1")
STOPS = ("raw", "status", "endpoint", "vector", "step")
INVALID = 0x8000000000000002


def command(base):
    need(base in BASES.values(), "test RAM placement")
    return ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
            "-cpu", "max,lpa2=off", "-m", "64M", "-smp", "1", "-nodefaults",
            "-display", "none", "-monitor", "none", "-serial", "none", "-nic", "none",
            "-no-reboot", "-S", "-gdb", "unix:g,server=on,wait=off",
            "-qmp", "unix:q,server=on,wait=off", "-d", "int", "-D", "int.log",
            "-device", f"loader,file=unit.bin,addr={base:#x},force-raw=on,cpu-num=0"]


def fixture(text, start, sites, sp, failure):
    """Preserve PC-relative layout. Only 19 linked words and 16 slots run here."""
    need(sp in (0,1) and type(failure) is bool, "test selectors")
    raw, ebs, vector = (sites[k] for k in ("raw","exit","vectors"))
    need(start == 4096 and start < raw == ebs+4 and not ebs%4 and
         ebs+116 <= vector < 65536 and sites["failure"] == ebs+108, "probe layout")
    data = bytearray(vector+2048)
    # MSR SPSel, #sp ; MSR DAIFClr, #5 ; MOV X19, #0xa55a
    # MOV X0, #(0 or 1<<63) ; ADD X0, X0, #(0 or 2) ; B raw
    struct.pack_into("<6I", data, 0, 0xd50040bf | (sp << 8), 0xd50345ff, 0xd294ab53,
                     0xd2f00000 if failure else 0xd2800000,
                     0x91000800 if failure else 0x91000000, 0x14000000 | ((raw-20)//4))
    data[raw:ebs+80] = text[raw-start:ebs+80-start]
    # SVC #0x51 or #0xe1 followed by B . if the SVC unexpectedly returns.
    struct.pack_into("<II", data, ebs+80, 0xd4000a21, 0x14000000)
    struct.pack_into("<II", data, ebs+108, 0xd4001c21, 0x14000000)
    data[vector:] = text[vector-start:vector+2048-start]
    need(data[vector:] == VECTORS, "unexpected vector content")
    return bytes(data)


def endpoints(sites, base, sp, failure):
    return [base+sites["raw"], base+sites["status"], base+sites["exit"]+(108 if failure else 80),
            base+sites["vectors"]+512*sp]


def capture(unit, cmd, points):
    # QMP and GDB are local UNIX sockets in a fresh private directory.
    # All executable test bytes are transient. Evidence is data only.
    with tempfile.TemporaryDirectory(prefix="opd-el1-") as name:
        d = Path(name)
        (d/"unit.bin").write_bytes(unit)
        with (d/"qemu.log").open("xb") as log:
            p = subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic()+8
            while not ((d/"g").exists() and (d/"q").exists()):
                need(p.poll() is None and time.monotonic() < deadline, "TCG startup")
                time.sleep(.02)
            with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
                gs.connect(str(d/"g"))
                qs.settimeout(8)
                qs.connect(str(d/"q"))
                g, q = RSP(gs), probe.QMP(qs)
                evidence = dict(command=cmd, blocks=q.call("query-block"), kvm=q.call("query-kvm"),
                                version=q.call("query-version"), unit_sha256=sha(unit), stops={})
                need(evidence["blocks"] == [] and not evidence["kvm"]["enabled"], "unexpected backend")
                for i, label in enumerate(STOPS):
                    if label == "step":
                        g.step()
                    else:
                        g.until(points[i])
                    need(q.call("query-status")["running"] is False, "running during snapshot")
                    hmp = q.call("human-monitor-command", **{"command-line":"info registers"})
                    regs = {name:g.read(name) for name in REGISTERS}
                    evidence["stops"][label] = dict(registers=regs, monitor=hmp)
                q.call("quit")
                need(p.wait(timeout=5) == 0, "abnormal TCG termination")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
        need(not (d/"qemu.log").stat().st_size, "QEMU diagnostic on stderr")
        evidence["exceptions"] = (d/"int.log").read_text().splitlines()
        return evidence


def verify(evidence, unit, sites, base, sp, failure):
    points = endpoints(sites, base, sp, failure)
    need(evidence["command"] == command(base) and evidence["blocks"] == [] and
         evidence["kvm"]["enabled"] is False and evidence["unit_sha256"] == sha(unit) and
         set(evidence["stops"]) == set(STOPS), "unit profile drift")
    def snapshot(label, address):
        row = evidence["stops"][label]
        r = row["registers"]
        need(set(r) == set(REGISTERS) and all(type(v) is int and 0 <= v < 1<<64 for v in r.values()),
             "register coverage")
        for reg in ("pc", "sp", "cpsr", "x0", "x9", "x10", "x19", "x20"):
            tag = f"X{int(reg[1:]):02}" if reg.startswith("x") else "PSTATE" if reg=="cpsr" else reg.upper()
            match = re.findall(r"\b"+tag+r"=([a-fA-F0-9]+)", row["monitor"])
            need(len(match) == 1 and int(match[0],16) == r[reg], "monitor mismatch: "+reg)
        need(r["pc"] == address and r["sp"] == 0 and not r["SCTLR"] & 0x1005 and
             r["x0"] == (INVALID if failure else 0) and r["x19"] == 0xa55a, "unexpected "+label)
        return r
    raw, status, end, vector, step = [snapshot(n,pc) for n,pc in zip(STOPS, points+[points[-1]], strict=True)]
    need(raw["cpsr"] & 0x3cf == 0x284+sp and raw["VBAR"] == raw["x20"] == 0, "bad initial state")
    v = base+sites["vectors"]
    need(all(r["x20"] == 0x280 and r["cpsr"] & 0x3c0 == 0x3c0 and r["VBAR"] == v and
             r["SCTLR"] == raw["SCTLR"] for r in (status, end, vector, step)), "lost EL1 ownership")
    need(all(r["ESR_EL1"] == r["ELR_EL1"] == r["SPSR_EL1"] == 0 for r in (raw,status,end)),
         "unexpected prior exception")
    need(status["x9"] == v and status["x10"] == 0x3c0 and
         end["x9"] == (v if failure else v+2048) and end["x10"] == (0x3c0 if failure else v+2048)
         and end["cpsr"] & 0xf == status["cpsr"] & 0xf == 4+sp, "wrong return branch")
    esr = 0x560000e1 if failure else 0x56000051
    elr = end["pc"]+4
    need(vector == step and vector["ELR_EL1"] == elr and vector["ESR_EL1"] == esr and
         vector["SPSR_EL1"] == end["cpsr"] and vector["cpsr"] & 0x3cf == 0x3c5,
         "wrong exception state or nonterminal vector")
    need(evidence["exceptions"] == ["Taking exception 2 [SVC] on CPU 0", "...from EL1 to EL1",
         f"...with ESR 0x15/{esr:#x}", f"...with ELR {elr:#x}",
         f"...to EL1 PC {points[-1]:#x} PSTATE 0x3c5"], "unexpected exception trace")
    return dict(vbar=hex(v), landing=hex(vector["pc"]), spsel=sp, status_input=hex(end["x0"]),
                daif_sample=hex(end["x20"]), daif_after=hex(end["cpsr"] & 0x3c0), esr=hex(esr),
                parked_after_step=True, unit_sha256=sha(unit))


def run(work, manifest, images, out, *, replay=None, kernel=prelog.KERNEL):
    """Replay without starting any guest. The outer receipt digest is caller-supplied."""
    filenames = {key:work/REL/(key+"EntryLogger.efi") for key in BASES}
    bound = labels.validate(work, manifest, filenames)
    need({k:v["pe_sha256"] for k,v in bound["targets"].items()} == images, "image pins")
    ref = pe.reference(kernel, prelog.DIGEST)
    meta = audit_kernel(kernel, require_standalone=True)
    if replay is not None:
        need(sha((out/"receipt.json").read_bytes()) == replay, "receipt digest")
    else:
        out.mkdir(mode=0o700)
    result = dict(status="TCG_EL1_VECTOR_UNIT_ONLY", physical_handoff="HOLD", uefi_used=False,
                  xnu_executed=False, synthetic_status=True, manifest=manifest, images=images,
                  evidence_sha256={}, cases={})
    for role,base in BASES.items():
        data = filenames[role].read_bytes()
        sites = review(data, ref, role, meta, pe_digest=images[role])["sites"]
        ins,text = paths.disassemble(data)
        for sp in (0,1):
            for error in (False,True):
                name = f"{role}-sp{sp}-" + ("error" if error else "success")
                file = out/(name+".json")
                unit = fixture(text, min(ins), sites, sp, error)
                if replay is None:
                    probe.emit(file, capture(unit, command(base), endpoints(sites, base, sp, error)))
                payload = file.read_bytes()
                result["evidence_sha256"][name] = sha(payload)
                result["cases"][name] = verify(json.loads(payload), unit, sites, base, sp, error)
    if replay is None:
        probe.emit(out/"receipt.json", result)
    else:
        need(result == json.loads((out/"receipt.json").read_bytes()), "receipt drift")
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    cli.add_argument("--kernel", type=Path, default=prelog.KERNEL)
    cli.add_argument("--input-sha256", required=True)
    cli.add_argument("--board", required=True)
    cli.add_argument("--qemu", required=True)
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--replay-sha256")
    args = cli.parse_args()
    report = run(args.work.resolve(), args.input_sha256, dict(Board=args.board, Qemu=args.qemu),
                 args.out, replay=args.replay_sha256, kernel=args.kernel)
    print(report["status"], len(report["cases"]), "receipt", sha((args.out/"receipt.json").read_bytes()))
