"""Isolated function test under TCG, never a cold boot or a tablet target.

Supply a RAM stack and PE_init_platform(false, &args) as a test caller. Use
the linked image unchanged, including its authentication and parser code.
Stop immediately after pe_identify_machine returns, before any I/O setup.
"""
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from board_timing import check, guest, host
from entry_telemetry import kernel, tcg
from physical.check import need

IMAGE = guest.mem.WORK/"kernel/52109868284/mach.opd2511.entrylog"
SHA = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"
FUNCTIONS = ("_PE_init_platform", "_SecureDTInit", "_pe_identify_machine")
DATA = ("_gPEClockFrequencyInfo", "_ml_timebase_scale_num", "_ml_timebase_scale_den")
CALLER, STACK = 0x41000000, 0x4a000000  # ArmVirt RAM only
# MRS X2,CPACR_EL1 / ORR X2,X2,#(3<<20) / MSR CPACR_EL1,X2 / ISB / BLR X3 / B .
# Enable SIMD for the vector loads in the compiled PE code, preserving other fields.
CALL = bytes.fromhex("421038d542046cb2421018d5df3f03d560003fd600000014")


@contextmanager
def virtual_cpu(payload, pa):
    cmd = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off",
           "-cpu", "max", "-smp", "1", "-m", "1024", "-S", "-nodefaults", "-display", "none",
           "-monitor", "none", "-serial", "none", "-nic", "none", "-no-reboot",
           "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off",
           "-device", f"loader,file=payload.bin,addr={pa:#x},force-raw=on",
           "-device", f"loader,file=caller.bin,addr={CALLER:#x},force-raw=on,cpu-num=0"]
    with TemporaryDirectory(dir=host.HERE) as tmp:
        d = Path(tmp)
        (d/"payload.bin").write_bytes(payload)
        (d/"caller.bin").write_bytes(CALL)
        proc = subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic()+8
            while not ((d/"g").exists() and (d/"q").exists()):
                need(proc.poll() is None and time.monotonic() < deadline, "TCG not ready")
                time.sleep(0.02)
            with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
                gs.connect(str(d/"g"))
                qs.settimeout(8)
                qs.connect(str(d/"q"))
                g, q = tcg.RSP(gs), tcg.probe.QMP(qs)
                need(g.read("pc") == CALLER and g.memory(CALLER, len(CALL)) == CALL
                     and g.read("cpsr") & 0xf == 5 and g.read("VBAR") == 0, "unexpected virtual reset")
                for vector in (0, 0x200, 0x400):
                    need(g.request(f"Z1,{vector:x},4") == "OK", "vector guard")
                yield g
                q.call("quit")
                need(proc.wait(timeout=8) == 0, "unclean TCG exit")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)


def call(symbols, r, original, tree, target):
    init, secure, identify = (symbols[x] for x in FUNCTIONS)
    rates, num, den = (symbols[x] for x in DATA)
    payload = bytearray(original)
    pa, args = r["pa"], r["args"]
    offset = args-pa
    need(CALLER+len(CALL) < pa < args and pa+len(payload) == args+0x4000 <= STACK-0x10000
         and all(pa < s < args for s in symbols.values()), "fixture RAM layout")
    need(0 < len(tree) <= 0x3000 and target in (0,24_000_000), "timing case")
    struct.pack_into("<QI", payload, offset+0x60, args+0x1000, len(tree))
    if target:
        value = f"timebase-hz={target}".encode()
        payload[offset+0x6c:offset+0x6c+len(value)] = value
    payload[offset+0x1000:offset+0x1000+len(tree)] = tree
    need(payload[:offset] == original[:offset], "changed kernel")
    with virtual_cpu(payload, pa) as g:
        for name, value in (("sp", STACK), ("x0", 0), ("x1", args), ("x3", init)):
            g.write64(name, value)
        g.until(init)
        need(g.read("x30") == CALLER+20 and g.read("CPACR") & 0x300000 == 0x300000,
             "test call")
        g.until(secure)
        need(g.read("x0") == args+0x1000 and g.read("x1") == len(tree), "SecureDTInit arguments")
        for i in range(0, len(tree), 512):
            part = tree[i:i+512]
            need(g.memory(args+0x1000+i,len(part)) == part, "ADT in guest")
        g.until(identify)
        need(g.read("x0") == args and g.read("x30") == init+0x100, "PE first pass")
        divisions = []
        for delta, ins, left, right in ((0x3e0, 0x9ac90908, "x8", "x9"),
                                        (0x3f8, 0x9ac80928, "x9", "x8")):
            pc = identify+delta
            g.until(pc)
            need(g.memory(pc, 4) == struct.pack("<I", ins) and g.read("x28") == rates, "UDIV site")
            a, b = g.read(left), g.read(right)
            g.step()
            need(g.read("pc") == pc+4 and g.read("ESR_EL1") == 0, "unexpected division stop")
            divisions.append([a, b, g.read("x8")])
        g.until(init+0x100)
        need(g.read("ESR_EL1") == 0 and g.read("sp") == STACK-0x50, "wrong PE return")
        words = list(struct.unpack("<10Q", g.memory(rates, 80)))
        ratio = [int.from_bytes(g.memory(s,4),"little") for s in (num, den)]
        return dict(clock_info=words, scale=ratio, udiv_operands_results=divisions,
                    bus_to_cpu=words[5:7], bus_to_dec=words[7:9],
                    return_pc=hex(g.read("pc")), virtual_cntfrq=g.read("CNTFRQ_EL0"))


def run():
    data, review = kernel.admit(IMAGE, SHA)
    r, payload = kernel.prepare(data, review, tcg.probe.LOW_DRAM)
    syms = guest.advance._load_symbols(data,extra=FUNCTIONS+DATA)
    addresses = {k:syms[k]-tcg.probe.LINK+r["pa"] for k in FUNCTIONS+DATA}
    with host.readers() as (dt,pe,exe):
        evidence = check.board(dt,pe,exe)
        _, projection = check.projection(dt,evidence["profile"])
    cases = {}
    for name in ("test-3ljw3elo", "test-5dbunzfm"):
        tree, sample = guest.replay(name)
        target = sample["target_hz"]
        freq = sample["pe_hz"]
        for source, blob, bus, cpu in (
                ("guest", tree, sample["apb_hz"], sample["cpu_hz"]),
                ("opd-properties", projection, 0, 0)):
            row = call(addresses, r, payload, blob, target)
            mult = 2*cpu//bus if bus else 0
            need(row["clock_info"] == [bus,cpu,freq,bus,1,mult,2,1,bus//freq,freq]
                 and row["udiv_operands_results"] == [[2*cpu,bus,mult],[bus,freq,bus//freq]]
                 and row["scale"] == sample["scale"], "linked PE results")
            mode = "scaled24" if target else "native19"
            cases[f"{source}-{mode}"] = row
    return dict(kernel_sha256=SHA, cases=cases, physical_handoff="HOLD", arm_init_called=False,
                clock_fields=["bus_hz","cpu_hz","dec_hz","bus_num","bus_den","bus_to_cpu_num",
                              "bus_to_cpu_den","bus_to_dec_num","bus_to_dec_den","timebase_hz"],
                scope="Isolated PE call with DRAM test inputs. No boot, board, IRQ or physical clock proof.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
