"""Small diskless TCG negative tests for the exact linked cold logger.

No UEFI, storage, passthrough, networking or panel. This is deliberately
a partial 128 MiB guest. The 256 MiB descriptors are never activated.
Injections affect only synthetic guest RAM or one readback register while
paused. No kernel instructions, checks, saved evidence or host devices change.
"""
import argparse
from binascii import crc_hqx
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from board_entry_memory import check as mem, prelog
from board_entry_memory.check import need
from bootstrap_trace.verify import COMPARE, PARK, REJECT, digest, hmp, terminal_registers
from entry_board import checkpoint as pin
from entry_telemetry import kernel, tcg

# The synthetic placement keeps all touched pages strictly inside RAM and
# disjoint from the test plane. It is not an admissible OS memory window.
BASE, GUEST, RAM = 0x40200000, 0x40000000, 128 << 20
LABEL = 0x54aa0104  # unique to this fixture, not a captured EFI or board label
CENTER = tcg.FRAME + tcg.OFFSET
CASES = {
    "control": PARK,
    "l1_outside_pool": 0x234,
    "last_kva_af_clear": 0x24c,
    "last_orange_corner": 0x2d0,
    "first_yellow_readback": 0x424,
    "last_yellow_readback": 0x424,
}
READBACK = {"first_yellow_readback": (6, 0), "last_yellow_readback": (95, 95)}
CMD = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off",
       "-cpu", "max", "-m", "128", "-smp", "1", "-nodefaults", "-display", "none",
       "-monitor", "none", "-serial", "none", "-nic", "none", "-no-reboot", "-S",
       "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off",
       "-device", f"loader,file=payload.bin,addr={BASE+mem.PREFIX:#x},force-raw=on,cpu-num=0",
       "-device", f"loader,file=plane.bgrx,addr={tcg.FRAME:#x},force-raw=on"]


def inputs():
    data, review = kernel.admit(pin.MACH, pin.KERNEL)
    old, buf = kernel.prepare(data, review, tcg.probe.LOW_DRAM)
    pa = BASE + mem.PREFIX
    r = {k: pa + v - old["pa"] for k, v in old.items()}
    need(GUEST <= BASE < pa < pa+len(buf) < tcg.FRAME and
         tcg.FRAME + 800*600*4 <= GUEST+RAM, "active memory extent")
    arg = r["args"]-pa
    struct.pack_into("<Q", buf, arg+16, pa)
    struct.pack_into("<Q", buf, arg+32, pa+len(buf))
    mem.check_boot_args(review["memory"], BASE, r["args"], buf[arg:arg+mem.ARGS_BYTES], 0)
    image, plane = tcg.inputs(r, buf, tcg.FRAME, LABEL)
    table, _ = prelog.expected(BASE, r["root"])
    after = bytearray(image)
    for address, value in table.items():
        struct.pack_into("<Q", after, address-pa, value)
    return r, image, plane, after


def pixel(x, y):
    return CENTER + y*tcg.STRIDE + x*4


def injection(case, r, tables, before):
    """Return one pre-logger RAM change or one paused transient register fault."""
    root = r["root"]
    l1 = root + mem.PAGE + 8*((mem.LINK >> 30) & 511)
    pointer, = struct.unpack_from("<Q", tables, l1-r["pa"])
    end = mem.LINK + 127*mem.BLOCK
    leaf = (pointer & -mem.PAGE) + 8*((end >> 21) & 511)
    value, = struct.unpack_from("<Q", tables, leaf-r["pa"])
    need(value == (BASE + 127*mem.BLOCK) | prelog.LEAF, "bad fixture KVA leaf")
    if case == "control":
        return None
    if case == "l1_outside_pool":
        return dict(kind="memory", address=l1, size=8, old=pointer, new=(root+mem.BOOT_TABLES)|3)
    if case == "last_kva_af_clear":
        return dict(kind="memory", address=leaf, size=8, old=value, new=value ^ 0x400)
    if case == "last_orange_corner":
        address = pixel(95, 95)
        old, = struct.unpack_from("<I", before, address-tcg.FRAME)
        return dict(kind="memory", address=address, size=4, old=old, new=old ^ 1)
    x, y = READBACK[case]
    address = pixel(x, y)
    old = (before[address-tcg.FRAME+3] << 24) | 0xffff00
    return dict(kind="register", at=r["log"]+COMPARE, register="x2",
                address=address, old=old, new=old ^ 1)


def record(root, label=LABEL):
    data = (bytes([0xef]) + (0x80000000).to_bytes(5, "little") +
            struct.pack("<IQI", 62500000, root, label))
    return data + struct.pack(">H", crc_hqx(data, 0xffff)) + b"\x30"


def predict(case, r, initial, tables):
    """Independent wire encoder. Derive the exact surface at a failed store."""
    plane, image = bytearray(initial), bytearray(tables)
    inj = injection(case, r, tables, initial)
    if inj and inj["kind"] == "memory":
        where = inj["address"]
        buf, p = (image, where-r["pa"]) if where < tcg.FRAME else (plane, where-tcg.FRAME)
        buf[p:p+inj["size"]] = inj["new"].to_bytes(inj["size"], "little")
        return plane, image, 0
    note = r["args"] - r["pa"] + tcg.RECORD
    payload = record(r["root"])
    image[note:note+25] = payload
    stores = render(plane, payload, inj["address"] if inj else None)
    return plane, image, stores


def render(plane, payload, stop_address=None):
    """Apply the expected BGR writes in logger order without changing reserved X."""
    n = bits = 0
    for y in range(16):
        for x in range(16):
            color = 0x80ff if x == y == 0 else 0xffff00
            if 0 < x < 15 and 0 < y < 15:
                bit = payload[bits//8] >> (7-bits%8)
                color = 0xffffff if (bit ^ x ^ y) & 1 else 0
                bits += 1
            for j in range(6):
                for i in range(6):
                    address = pixel(6*x+i, 6*y+j)
                    at = address-tcg.FRAME
                    plane[at:at+3] = color.to_bytes(3, "little")
                    n += 1
                    if address == stop_address:
                        return n
    need(stop_address is None and n == 9216 and bits == 196, "fixture pixel coverage")
    return n


@contextmanager
def guest(scratch, dest, *, command=CMD):
    with (dest/"tcg.log").open("xb") as log:
        proc = subprocess.Popen(command, cwd=scratch, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+10
        while not all((scratch/n).exists() for n in ("g", "q")):
            need(proc.poll() is None and time.monotonic() < deadline, "guest startup")
            time.sleep(.02)
        with socket.socket(socket.AF_UNIX) as rsp, socket.socket(socket.AF_UNIX) as monitor:
            rsp.connect(str(scratch/"g"))
            monitor.settimeout(10)
            monitor.connect(str(scratch/"q"))
            q, g = tcg.probe.QMP(monitor), tcg.RSP(rsp)
            need(q.call("query-block") == [], "unexpected guest block device")
            yield q, g
            q.call("quit")
            need(proc.wait(timeout=8) == 0, "guest shutdown")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=8)


def stop(g, candidates):
    for pc in candidates:
        need(g.request(f"Z1,{pc:x},4") == "OK", "install breakpoint")
    need(g.request("c")[:3] in ("S05", "T05"), "guest did not stop")
    pc = g.read("pc")
    for addr in candidates:
        need(g.request(f"z1,{addr:x},4") == "OK", "remove breakpoint")
    need(pc in candidates, "unexpected PC")
    return pc


def inject(g, inj):
    if inj is None:
        return
    addr, old, new = (inj[k] for k in ("address", "old", "new"))
    if inj["kind"] == "memory":
        size = inj["size"]
        raw = new.to_bytes(size, "little")
        need(g.memory(addr, size) == old.to_bytes(size, "little"), "inconsistent old data")
        need(g.request(f"M{addr:x},{size:x}:{raw.hex()}") == "OK" and g.memory(addr, size) == raw,
             "RAM injection")
        return
    # Use a write watchpoint once, instead of skipping any kernel instruction.
    need(g.request(f"Z2,{addr:x},4") == "OK", "write watchpoint")
    status = g.request("c")
    need(status[:3] in ("S05", "T05") and g.request(f"z2,{addr:x},4") == "OK", "watchpoint stop")
    need(g.read("pc") in (inj["at"]-12, inj["at"]-8), "unexpected store PC")
    g.until(inj["at"])
    need(g.read("x9")+g.read("x11") == addr and g.read("x2") == g.read("x0") == old and
         g.memory(addr, 4) == old.to_bytes(4, "little"), "wrong readback site")
    g.write64("x2", new)


def capture(dest, scratch, case, inputs):
    r, image, plane, tables = inputs
    dest.mkdir()
    emit = tcg.probe.emit
    inj = injection(case, r, tables, plane)
    emit(dest/"fault.json", inj)
    with guest(scratch, dest) as (q, g):
        g.write64("x0", r["args"])
        g.write64("pc", r["entry"])
        def at(name):
            tcg.probe.snapshot(g, q, dest, name)
        def payload():
            return tcg.dump(q, scratch/"memory.bin", r["pa"], len(image))
        at("start")
        need(payload() == image, "initial linked payload")
        g.until(r["first"])
        at("first_cpu")
        g.until(r["log"])
        at("before_log")
        need(payload() == tables, "cold table writes")
        need(tcg.dump(q, scratch/"prior.bgrx", tcg.FRAME, len(plane)) == plane, "pre-log plane")
        inject(g, inj)
        if case != "control":
            # The same comparison executes in a loop. Stop at the faulting
            # memory read first to avoid sampling an earlier, valid block.
            if case in ("l1_outside_pool", "last_kva_af_clear"):
                watch = f"3,{inj['address']:x},8"
                need(g.request("Z"+watch) == "OK", "table read watchpoint")
                need(g.request("c")[:3] in ("S05", "T05") and g.request("z"+watch) == "OK",
                     "table read stop")
                site = 0x214 if case == "l1_outside_pool" else 0x23c
                need(g.read("pc")-r["log"] in (site, site+4), "wrong table read PC")
            g.until(r["log"]+CASES[case])
            at("gate")
        stop(g, (r["park"], r["reject"]))
        at("terminal")
        final = payload()
        note = r["args"]-r["pa"]+tcg.RECORD
        where = r["root"]-r["pa"]
        (dest/"scratch.bin").write_bytes(final[note:note+25])
        (dest/"tables.bin").write_bytes(final[where:where+mem.BOOT_TABLES])
        tcg.dump(q, dest/"terminal.bgrx", tcg.FRAME, len(plane))
        emit(dest/"payload.json", dict(loaded=digest(image), before_log=digest(tables), final=digest(final)))


def verify_case(dest, case, inputs):
    from entry_board.replay import registers
    r, image, plane, tables = inputs
    expected, final, stores = predict(case, r, plane, tables)
    need(json.loads((dest/"fault.json").read_bytes()) == injection(case, r, tables, plane), "fault vector")
    need(json.loads((dest/"payload.json").read_bytes()) ==
         dict(loaded=digest(image), before_log=digest(tables), final=digest(final)), "payload drift")
    note = r["args"]-r["pa"]+tcg.RECORD
    where = r["root"]-r["pa"]
    need((dest/"scratch.bin").read_bytes() == final[note:note+25] and
         (dest/"tables.bin").read_bytes() == final[where:where+mem.BOOT_TABLES], "record or table drift")
    need((dest/"terminal.bgrx").read_bytes() == expected, "terminal pixels")
    terminal = r["park" if case == "control" else "reject"]
    states = {"start": r["entry"], "first_cpu": r["first"], "before_log": r["log"], "terminal": terminal}
    if case != "control":
        states["gate"] = r["log"]+CASES[case]
    for name, pc in states.items():
        regs = registers(dest, name, pc)
        need(not regs["SCTLR"] & 0x1005 and regs["cpsr"] & 0x3cc == 0x3c4 and
             not any(regs[k] for k in ("TCR_EL1", "TTBR0_EL1", "TTBR1_EL1", "ESR_EL1")),
             "unexpected translation or EL")
        if name in ("start", "first_cpu"):
            need(regs["x0"] == r["args"], "missing arguments")
        else:
            need(regs["x20"] == r["args"] and regs["x25"] == r["root"] and regs["x23"] == r["pa"],
                 "changed cold state")
    x = hmp(dest/"terminal.txt")
    if case == "control":
        terminal_registers(x, r, CENTER, tcg.STRIDE)
    else:
        gate = hmp(dest/"gate.txt")
        need(gate == x, "registers changed during rejection branch")
        if case in READBACK:
            address = pixel(*READBACK[case])
            need(x[9]+x[11] == address and x[2] == x[0]^1 and
                 x[0] == struct.unpack_from("<I", expected, address-tcg.FRAME)[0], "readback mismatch")
        elif case == "l1_outside_pool":
            need(x[9] == x[12] == r["root"]+mem.BOOT_TABLES, "expected L1 pool rejection")
        elif case == "last_kva_af_clear":
            need(x[6] == mem.LINK+127*mem.BLOCK and x[8] == 1 and not x[10] & 0x400,
                 "expected last KVA block rejection")
        elif case == "last_orange_corner":
            need((x[0], x[2]) == (0xff4001, 0xff4000), "expected orange rejection")
    return dict(pcs={k: hex(v) for k, v in states.items()}, terminal="PARK" if case == "control" else "REJECT",
                expected_pixel_stores=stores, scratch=final[note:note+25].hex(), frame_sha256=digest(expected),
                last_corner_bgrx=expected[pixel(95,95)-tcg.FRAME:pixel(95,95)-tcg.FRAME+4].hex())


def run(folder, replay):
    inp = inputs()
    if not replay:
        folder.mkdir(mode=0o700)
        tcg.probe.emit(folder/"command.json", CMD)
        (folder/"version.txt").write_bytes(subprocess.check_output([CMD[0], "--version"]))
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            (scratch/"payload.bin").write_bytes(inp[1])
            (scratch/"plane.bgrx").write_bytes(inp[2])
            for name in CASES:
                capture(folder/name, scratch, name, inp)
    need(json.loads((folder/"command.json").read_bytes()) == CMD, "command drift")
    result = {name: verify_case(folder/name, name, inp) for name in CASES}
    correct, rejected = (result[name] for name in ("control", "last_yellow_readback"))
    need(correct["frame_sha256"] == rejected["frame_sha256"] and correct["scratch"] == rejected["scratch"]
         and correct["terminal"] != rejected["terminal"], "missing counterexample")
    files = {}
    for path in sorted(folder.rglob("*")):
        need(not path.is_symlink(), "redirected witness")
        if path.is_file() and path != folder/"result.json":
            files[path.relative_to(folder).as_posix()] = digest(path.read_bytes())
    report = dict(status="TCG_LOGGER_FAULT_CONTROLS_ONLY", cases=result, files=files,
                  label=hex(LABEL), kernel_sha256=pin.KERNEL, physical_handoff="HOLD",
                  arm_init_executed=False, uefi=False, valid_boot_window=False,
                  screen_proves_park=False, guest_ram_bytes=RAM,
                  scope="Pre-MMU partial RAM only. Synthetic fault inputs. No board or scanout observation.")
    if replay:
        need(report == json.loads((folder/"result.json").read_bytes()), "receipt mismatch")
    else:
        tcg.probe.emit(folder/"result.json", report)
    print(json.dumps(result, indent=2))
    print("Receipt SHA-256", digest((folder/"result.json").read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.replay:
        need(args.sha256 and not args.replay.is_symlink(), "replay needs a pinned receipt")
        mem.sealed(args.replay/"result.json", args.sha256)
        run(args.replay, True)
        mem.sealed(args.replay/"result.json", args.sha256)
    else:
        need(not args.sha256, "digest is for replay")
        run(args.capture.absolute(), False)


if __name__ == "__main__":
    main()
