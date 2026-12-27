"""Shared local TCG capture mechanics. Callers separately admit their own images."""
import json
import re
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

from entry_telemetry import decode
from physical.check import bootstrap

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent / "m1-work"
sys.path.insert(0, str(ROOT / "entry"))
import entry as probe
from rsp import RSP, check

MAGIC = 0x31524c45
FRAME = 0x46ca0000
OFFSET = 252 * 3200 + 352*4
TAG = 0x480
RECORD = TAG + 64
STRIDE = 3200


def sampled_pc(image, start, end, pa):
    # The first instruction after MRS X3/MPIDR, X4/CNTFRQ, X5/MIDR.
    mrs = struct.pack("<III", 0xd53800a3, 0xd53be004, 0xd5380005)
    check(image[start:end].count(mrs) == 1, "ambiguous register capture")
    return pa + image.index(mrs, start, end) + len(mrs)


def background():
    # Deliberately invalid EBS interior. Distinct X bytes expose clobbers.
    surface = bytearray(b"".join(bytes([42, 17, 101, i]) for i in range(256)) * (800*600//256))
    surface[OFFSET:OFFSET+3] = bytes.fromhex("ff8000")
    for delta in (380, 95*STRIDE, 95*STRIDE+380):
        surface[OFFSET+delta:OFFSET+delta+3] = bytes.fromhex("0040ff")
    return surface


def inputs(regions, buf, plane, label, *, canary=False):
    buf = bytearray(buf)
    off = regions["args"] - regions["pa"]
    if canary:
        buf[off+TAG:] = bytes([0xa5])*(len(buf)-off-TAG)
    struct.pack_into("<4I6Q", buf, off+TAG, MAGIC, MAGIC^0xffffffff, label, label^0xffffffff,
                     plane+OFFSET, STRIDE, regions["root"], regions["args"], regions["pa"], regions["log"])
    return buf, background()


def dump(q, path, pa, length):
    q.call("pmemsave", val=pa, size=length, filename=str(path))
    raw = path.read_bytes()
    check(len(raw) == length, "short memory dump")
    return raw


def capture(g, q, d, r, plane, image, before, success):
    g.write64("x0", r["args"])
    g.write64("pc", r["entry"])
    start = probe.snapshot(g, q, d, "start")
    check(start["pc"] == r["entry"] and start["x0"] == r["args"] and
          start["cpsr"] & 0x3cc == 0x3c4 and not start["SCTLR"] & 0x1005, "wrong initial state")
    check(dump(q, d/"loaded.bin", r["pa"], len(image)) == image, "loader mismatch")
    if "first" in r:
        dump(q, d/"prefix_initial.bin", r["pa"]-16384, 16384)
        g.until(r["first"])
        probe.snapshot(g, q, d, "first_cpu")
    g.until(r["log"])
    begin = probe.snapshot(g, q, d, "before_log")
    check(begin["x25"] == r["root"] and begin["x20"] == r["args"] and
          begin["x23"] == r["pa"] and begin["x22"] == probe.LINK and
          begin["x24"] == probe.WINDOW and begin["ESR_EL1"] == 0, "unexpected bootstrap registers")
    check(dump(q, d/"at_log.bgrx", plane, len(before)) == before, "pre-log pixels changed")
    dump(q, d/"at_log.bin", r["pa"], len(image))
    if success:
        g.until(r["sampled"])
        regs = {reg: g.read(reg) for reg in ("pc", "x1", "x3", "x4", "x5", "x27", "CNTFRQ_EL0")}
        probe.emit(d/"sampled.json", regs)
    for pc in (r["park"], r["reject"]):
        check(g.request(f"Z1,{pc:x},4") == "OK", "terminal breakpoint")
    stop = g.request("c")
    check(stop[:3] in ("S05", "T05"), "terminal stop " + stop)
    probe.snapshot(g, q, d, "terminal")
    dump(q, d/"after.bin", r["pa"], len(image))
    dump(q, d/"after.bgrx", plane, len(before))
    if "first" in r:
        dump(q, d/"prefix_final.bin", r["pa"]-16384, 16384)


def verify_case(d, r, plane, image, before, success, *, label):
    # Replay saved memory and register captures without launching a guest.
    dram_size = probe.HIGH_DRAM if r["pa"] >= 1 << 32 else probe.LOW_DRAM
    check(json.loads((d/"command.json").read_bytes()) == command(r, plane, dram_size),
          "unexpected VM command")
    check((d/"image.bin").read_bytes() == image, "loaded image")
    check((d/"initial.bgrx").read_bytes() == before, "unexpected synthetic surface")
    return _verify(d, r, plane, image, before, success, label=label, tcr=0, esr=0)


def verify_firmware(d, r, plane, image, before, *, label, tcr, esr):
    """Replay only a successful ArmVirt transition from a caller-audited launch.

    The firmware observer supplies the expected payload, retained orange plane
    and pre-DarwinEnter TCR/ESR values. QEMU is never started by this function.
    """
    check(type(tcr) is int and 0 < tcr < (1 << 64) and type(esr) is int and 0 <= esr < (1 << 64),
          "missing inherited TCR or ESR")
    check("first" in r and plane in (FRAME, FRAME+0x10000), "missing firmware observation geometry")
    return _verify(d, r, plane, image, before, True, label=label, tcr=tcr, esr=esr)


def _verify(d, r, plane, image, before, success, *, label, tcr, esr):
    def regs(label):
        saved = {k: int(v, 0) for k, v in json.loads((d/(label+".json")).read_bytes()).items()}
        hmp = (d/(label+".txt")).read_text()
        for k in ("pc", "sp", "cpsr", "x0", "x1", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x30"):
            reg = f"X{int(k[1:]):02}" if k.startswith("x") else "PSTATE" if k == "cpsr" else k.upper()
            observed = re.findall(r"\b"+reg+r"=([0-9a-fA-F]+)", hmp)
            check(len(observed) == 1 and int(observed[0], 16) == saved[k], "register drift: "+k)
        check(saved["TCR_EL1"] == tcr and saved["ESR_EL1"] == esr, "TCR or ESR drift: "+label)
        return saved

    start, begin, end = map(regs, ("start", "before_log", "terminal"))
    if "first" in r:
        cold = regs("first_cpu")
        check(cold["pc"] == r["first"] and cold["x0"] == r["args"]
              and not cold["SCTLR"] & 0x1005, "unexpected _start_first_cpu")
        check((d/"prefix_initial.bin").read_bytes() == bytes(16384) == (d/"prefix_final.bin").read_bytes(),
              "nonzero kernel prefix")
    check(start["pc"] == r["entry"] and start["x0"] == r["args"] and
          start["cpsr"] & 0x3cc == 0x3c4 and not start["SCTLR"] & 0x1005, "wrong initial state")
    check((d/"loaded.bin").read_bytes() == image, "loaded image")
    check(len(before) == 800*600*4 and (d/"at_log.bgrx").read_bytes() == before,
          "unexpected surface at log entry")
    check(begin["pc"] == r["log"] and begin["x25"] == r["root"] and begin["x20"] == r["args"]
          and begin["x23"] == r["pa"] and begin["x22"] == probe.LINK
          and begin["x24"] == probe.WINDOW and begin["cpsr"] & 0x3cf == 0x3c4
          and not begin["SCTLR"] & 0x1005, "unexpected log entry")
    memory = (d/"at_log.bin").read_bytes()
    final = (d/"after.bin").read_bytes()
    pixels = (d/"after.bgrx").read_bytes()
    off = r["root"]-r["pa"]
    check(memory[:off] == image[:off] and memory[off+decode.TABLE_BYTES:] == image[off+decode.TABLE_BYTES:],
          "unexpected change before logger")
    tables = memory[off:off + decode.TABLE_BYTES]
    coverage = probe.validate_tables(tables, r["root"], r["pa"], probe.WINDOW)
    check(coverage["l2_blocks_each"] == 128, "partial bootstrap coverage")
    # Also walk the entire valid L1 and L2 population, rejecting extra mappings.
    bootstrap(tables, r["root"], r["pa"])
    check(end["pc"] == r["park" if success else "reject"] and not end["SCTLR"] & 0x1005,
          "unexpected logger exit")
    stable = ("x20", "x21", "x22", "x23", "x24", "x25", "x26", "x30", "sp", "VBAR", "SCTLR",
              "TTBR0_EL1", "TTBR1_EL1")
    check(all(begin[k] == end[k] for k in stable) and end["cpsr"] & 0x3cf == 0x3c4,
          "logger changed cold boot context")
    args_off = r["args"] - r["pa"]
    note = args_off + RECORD
    check(memory[:note] == final[:note] and memory[note+25:] == final[note+25:], "stray image write")
    if success:
        accepted = decode.inspect(d/"after.bgrx", label)
        sampled = json.loads((d/"sampled.json").read_bytes())
        check(sampled["pc"] == r["sampled"] and sampled["x27"] == label
              and sampled["x1"] == begin["cpsr"] & 0x3c0 and sampled["x5"] == 0xf0510
              and sampled["x4"] == sampled["CNTFRQ_EL0"] == 62500000 and sampled["x3"] == 0x80000000,
              "unexpected MRS observations")
        fields = accepted["entry"]
        check(fields == dict(tile_id=label, daif=begin["cpsr"] & 0x3c0,
                             bootstrap_pagetables=begin["x25"], hz=sampled["x4"], mpidr=sampled["x3"]),
              "RAM record differs from registers")
        coverage["observation"] = accepted
        check(bytes.fromhex(accepted["raw"]) + b"\x30" == final[note:note+25], "payload scratch")
        check(before[3::4] == pixels[3::4], "changed X channel")
        outside = bytearray(pixels)
        for row in range(96):
            pos = OFFSET + row * STRIDE
            outside[pos:pos+384] = before[pos:pos+384]
        check(before == outside, "outside pixels changed")
    else:
        check(before == pixels and memory == final, "rejection changed pixels or memory")
    return coverage | dict(terminal=hex(end["pc"]), plane=hex(plane),
                           terminal_status="PARK" if success else "REJECT")


def command(r, plane, dram_size):
    """Only two virtual kernel placements and two synthetic test RAM planes."""
    check(dram_size in (probe.LOW_DRAM, probe.HIGH_DRAM)
          and r["pa"] == probe.window_for(dram_size) + (probe.LINK & probe.MASK)
          and plane in (FRAME, FRAME+0x10000), "unexpected TCG window")
    return ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off",
           "-cpu", "max", "-m", str(dram_size >> 20), "-smp", "1", "-nodefaults", "-display", "none",
           "-monitor", "none", "-serial", "none", "-nic", "none", "-no-reboot", "-S",
           "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off",
           "-device", f"loader,file=image.bin,addr={r['pa']:#x},force-raw=on,cpu-num=0",
           "-device", f"loader,file=initial.bgrx,addr={plane:#x},force-raw=on"]


def run(d, r, plane, image, before, success, *, label, dram_size):
    cmd = command(r, plane, dram_size)
    d.mkdir()
    (d/"image.bin").write_bytes(image)
    (d/"initial.bgrx").write_bytes(before)
    probe.emit(d/"command.json", cmd)
    with (d/"tcg.log").open("xb") as log:
        proc = subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+10
        while not ((d/"g").exists() and (d/"q").exists()):
            check(proc.poll() is None and time.monotonic() < deadline, "VM not ready")
            time.sleep(.02)
        with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
            gs.connect(str(d/"g"))
            qs.settimeout(10)
            qs.connect(str(d/"q"))
            q, g = probe.QMP(qs), RSP(gs)
            capture(g, q, d, r, plane, image, before, success)
            q.call("quit")
            check(proc.wait(timeout=8) == 0, "VM did not stop")
            return verify_case(d, r, plane, image, before, success, label=label)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=8)
