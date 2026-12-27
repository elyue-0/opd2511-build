"""Small resident TCG test of the original linked logger at two historical high PAs.

No EFI, storage, display, network, ADT, real board or post-MMU execution.
Capture requires an isolated cgroup v2 with a 512 MiB memory and zero swap
ceiling. Replay never invokes QEMU. Only specific small regions are read.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import NamedTuple

from board_entry_memory import check as mem, prelog
from board_entry_memory.check import need
from bootstrap_trace import faults
from bootstrap_trace.verify import digest, hmp, terminal_registers
from entry_board import checkpoint as pin
from entry_board.replay import registers
from entry_telemetry import decode, kernel, placement, tcg
from physical.check import bootstrap


BASE, DRAM, LIMIT = 0x886000000, 34 << 30, 512 << 20
LABEL = 0x56aa0401
# Observed at the same PA in the prior ordinary ArmVirt test-gsws3hdj.
ORDINARY_TABLE_SHA = "0a419a229ad0fa0216ccf1590afcc3387f5dd77d865c73d4e65e9fe8590e35b8"
CROSSING = 0x8ffe00000
CROSSING_LABEL = 0x56aa0402
# Computed independently using prelog.expected before the carry test.
CROSSING_TABLE_SHA = "9106f9978011351516b18edf23263e3803bcdbe542511729e4a9e29c5b95f370"
CASES = dict(control=0, truncated_root=0x110, truncated_leaf=0x258)
CARRY_CASES = dict(control=0, lost_carry=0x258)


class Profile(NamedTuple):
    base: int
    dram: int
    label: int
    cases: dict


def profile(r):
    base = r["pa"] - mem.PREFIX
    need(base in (BASE, CROSSING), "unsupported direct guest PA")
    if base == BASE:
        return Profile(base, DRAM, LABEL, CASES)
    return Profile(base, 36 << 30, CROSSING_LABEL, CARRY_CASES)


def command(r):
    base, dram, _, _ = profile(r)
    cmd = faults.CMD.copy()
    cmd[cmd.index("-m")+1] = str(dram >> 20)
    cmd[cmd.index("-machine")+1] += ",memory-backend=ram"
    cmd[cmd.index("-device")+1] = f"loader,file=payload.bin,addr={base+mem.PREFIX:#x},force-raw=on,cpu-num=0"
    return cmd + ["-object", f"memory-backend-ram,id=ram,size={dram >> 30}G,prealloc=off,reserve=off,dump=off"]


def budget():
    domain = Path("/proc/self/cgroup").read_text().strip()
    need(domain.startswith("0::/") and "\n" not in domain, "requires an isolated cgroup v2")
    cgroup = Path("/sys/fs/cgroup") / domain[4:]
    def read(name):
        return (cgroup/("memory."+name)).read_text().strip()
    need(read("max") == str(LIMIT) and read("swap.max") == "0",
         "capture requires MemoryMax=512M and MemorySwapMax=0")
    events = {k: int(v) for k, v in (row.split() for row in read("events").splitlines())}
    result = dict(max_bytes=int(read("max")), swap_max=int(read("swap.max")),
                  peak_bytes=int(read("peak")), events=events)
    budget_check(result)
    return result


def budget_check(stats):
    need(stats["max_bytes"] == LIMIT and stats["swap_max"] == 0 and 0 < stats["peak_bytes"] <= LIMIT
         and not any(stats["events"][k] for k in ("max", "oom", "oom_kill")), "host memory limit")


def prepare(*, crossing=False):
    data, review = kernel.admit(pin.MACH, pin.KERNEL)
    r, buf = kernel.prepare(data, review, DRAM)
    need(r["pa"] == BASE+mem.PREFIX, "seed placement")
    if crossing:
        # Relocate only the synthetic PA fields. Keep link VAs and code fixed.
        r = {k: v+CROSSING-BASE for k, v in r.items()}
        off = r["args"]-r["pa"]
        struct.pack_into("<Q", buf, off+16, r["pa"])
        struct.pack_into("<Q", buf, off+32, r["pa"]+len(buf))
        mem.check_boot_args(review["memory"], CROSSING, r["args"], buf[off:off+mem.ARGS_BYTES], 0)
        need(r["root"]+mem.BOOT_TABLES < CROSSING+mem.BLOCK < r["entry"] < r["args"],
             "missing high-word carry")
    base, dram, label, _ = profile(r)
    need(base+mem.SPAN <= faults.GUEST+dram and
         faults.GUEST < tcg.FRAME < tcg.FRAME+800*600*4 <= base, "bad virtual placement")
    image, plane = tcg.inputs(r, buf, tcg.FRAME, label)
    return r, image, plane, review


def tables(r):
    target = bytearray(mem.BOOT_TABLES)
    base = profile(r).base
    mapping, pages = prelog.expected(base, r["root"])
    expected = (4, 258) if base == BASE else (5, 259)
    need((pages, len(mapping)) == expected, "mapping population")
    for address, value in mapping.items():
        struct.pack_into("<Q", target, address-r["root"], value)
    need(digest(target) == (ORDINARY_TABLE_SHA if base == BASE else CROSSING_TABLE_SHA),
         "reference disagreement")
    return target


def fault(case, r, table):
    base, _, _, cases = profile(r)
    need(case in cases, "unexpected case")
    if case == "control":
        return None
    if case == "lost_carry":
        # First block in the second identity L2 page. Hold just PA[32] low.
        address = r["root"]+3*mem.PAGE
        old, = struct.unpack_from("<Q", table, address-r["root"])
        need(old == (base+mem.BLOCK) | prelog.LEAF, "unexpected carry leaf")
        return dict(kind="memory", address=address, size=8, old=old, new=old ^ (1 << 32))
    if case == "truncated_root":
        address, old = r["args"]+tcg.TAG+32, r["root"]
    else:
        l1 = mem.PAGE + 8*((mem.LINK >> 30) & 511)
        ptr, = struct.unpack_from("<Q", table, l1)
        address = (ptr & -mem.PAGE) + 8*(((mem.LINK+127*mem.BLOCK) >> 21) & 511)
        old, = struct.unpack_from("<Q", table, address-r["root"])
        need(old == (BASE+127*mem.BLOCK) | prelog.LEAF, "unexpected last leaf")
    need(old >> 32 & 0xffff == 8, "control requires a high physical address")
    return dict(kind="memory", address=address, size=8, old=old, new=old & ~(0xffff << 32))


def selected(r):
    return dict(entry=(r["entry"], 4), cold=(r["first"], r["reject"]+8-r["first"]),
                args=(r["args"], tcg.RECORD+25))


def capture(d, tmp, case, inp):
    r, image, plane, _ = inp
    d.mkdir()
    emit = tcg.probe.emit
    inj = fault(case, r, tables(r))
    emit(d/"fault.json", inj)
    with faults.guest(tmp, d, command=command(r)) as (q, g):
        emit(d/"machine.json", dict(block=q.call("query-block"), kvm=q.call("query-kvm"),
                                   ram=q.call("query-memory-size-summary")))
        g.write64("x0", r["args"])
        g.write64("pc", r["entry"])
        def at(name):
            tcg.probe.snapshot(g, q, d, name)
        at("start")
        observed = {}
        for key, (addr, size) in selected(r).items():
            raw = g.memory(addr, size)
            off = addr-r["pa"]
            need(raw == image[off:off+size], "initial loaded range "+key)
            observed[key] = digest(raw)
        emit(d/"loaded.json", observed)
        tcg.dump(q, d/"initial.bin", r["root"], mem.BOOT_TABLES)
        g.until(r["first"])
        at("first_cpu")
        g.until(r["log"])
        at("before_log")
        tcg.dump(q, d/"generated.bin", r["root"], mem.BOOT_TABLES)
        prior = tcg.dump(q, tmp/"prior.bgrx", tcg.FRAME, len(plane))
        need(prior == plane, "pre-log plane")
        emit(d/"prior.json", digest(prior))
        faults.inject(g, inj)
        if case in ("truncated_leaf", "lost_carry"):
            watch = f"3,{inj['address']:x},8"
            need(g.request("Z"+watch) == "OK" and g.request("c")[:3] in ("S05", "T05")
                 and g.request("z"+watch) == "OK", "leaf read")
            need(g.read("pc")-r["log"] in (0x23c, 0x240), "unexpected read site")
        if inj:
            g.until(r["log"]+profile(r).cases[case])
            at("gate")
        else:
            g.until(r["sampled"])
            keys = ("pc", "x1", "x3", "x4", "x5", "x27", "CNTFRQ_EL0")
            emit(d/"sampled.json", {k: g.read(k) for k in keys})
        faults.stop(g, (r["park"], r["reject"]))
        at("terminal")
        tcg.dump(q, d/"final.bin", r["root"], mem.BOOT_TABLES)
        tcg.dump(q, d/"args.bin", r["args"], tcg.RECORD+25)
        tcg.dump(q, d/"terminal.bgrx", tcg.FRAME, len(plane))


def collect(folder, inp):
    budget()
    folder.mkdir(mode=0o700)
    cmd = command(inp[0])
    tcg.probe.emit(folder/"command.json", cmd)
    (folder/"version.txt").write_bytes(subprocess.check_output([cmd[0], "--version"]))
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        (scratch/"payload.bin").write_bytes(inp[1])
        (scratch/"plane.bgrx").write_bytes(inp[2])
        for case in profile(inp[0]).cases:
            capture(folder/case, scratch, case, inp)
            budget()
    tcg.probe.emit(folder/"budget.json", budget())


def state(d, case, r, review):
    _, _, label, cases = profile(r)
    pcs = dict(start=r["entry"], first_cpu=r["first"], before_log=r["log"])
    if case != "control":
        pcs["gate"] = r["log"]+cases[case]
    pcs["terminal"] = r["park" if case == "control" else "reject"]
    states = {name: registers(d, name, pc) for name, pc in pcs.items()}
    kernel._check_context(d, r, review["memory"]["offsets"])
    before = states["before_log"]
    need((before["x20"], before["x22"], before["x23"], before["x24"], before["x25"]) ==
         (r["args"], mem.LINK, r["pa"], mem.WINDOW, r["root"]), "unexpected cold arguments")
    for name, regs in states.items():
        need(not any(regs[k] for k in ("TCR_EL1", "ESR_EL1", "TTBR0_EL1", "TTBR1_EL1"))
             and not regs["SCTLR"] & 0x1005, "unexpected translation or exception")
        if name in ("start", "first_cpu"):
            need(regs["x0"] == r["args"] and regs["cpsr"] & 0x3cf == 0x3c5, "cold EL or x0")
        else:
            need(regs["cpsr"] & 0x3cf == 0x3c4 and
                 all(regs[k] == before[k] for k in ("x20", "x21", "x22", "x23", "x24", "x25",
                                                      "x26", "x30", "sp", "VBAR", "SCTLR")), "cold state drift")
    x = hmp(d/"terminal.txt")
    if case == "control":
        terminal_registers(x, r, faults.CENTER, tcg.STRIDE)
        need(read(d/"sampled.json") == dict(pc=r["sampled"], x1=0x3c0, x3=0x80000000,
             x4=62500000, x5=0xf0510, x27=label, CNTFRQ_EL0=62500000), "MRS drift")
    else:
        need(hmp(d/"gate.txt") == x and not states["gate"]["cpsr"] & (1 << 30) and
             states["gate"]["cpsr"] == states["terminal"]["cpsr"], "wrong B.NE rejection")
        if case == "truncated_root":
            need(x[0] == r["root"] & 0xffffffff and x[19] == r["args"]+tcg.TAG,
                 "root high bits were not lost")
        elif case == "lost_carry":
            need(x[6] == r["pa"]+mem.BLOCK and x[7] == CROSSING+mem.BLOCK and x[8] == 127
                 and x[9] == r["root"]+3*mem.PAGE and x[10] == x[7] ^ (1 << 32)
                 and x[13] == r["root"], "not the first carried identity leaf")
        else:
            need(x[6] == mem.LINK+127*mem.BLOCK and x[7] == BASE+127*mem.BLOCK and
                 x[8] == 1 and x[10] == x[7] & 0xffffffff and x[13] == r["root"]+mem.PAGE,
                 "not the last KVA leaf address check")
    return {key: hex(val) for key, val in pcs.items()}


def read(path):
    return json.loads(path.read_bytes())


def verify_case(d, case, inp):
    r, image, plane, review = inp
    base, dram, label, _ = profile(r)
    machine = read(d/"machine.json")
    need(machine["block"] == [] and machine["kvm"]["enabled"] is False and
         machine["ram"] == {"base-memory": dram, "plugged-memory": 0}, "wrong guest setup")
    need(read(d/"prior.json") == digest(plane), "pre-log plane drift")
    loaded = read(d/"loaded.json")
    for key, (addr, length) in selected(r).items():
        off = addr-r["pa"]
        need(loaded[key] == digest(image[off:off+length]), "loaded region drift")
    pcs = state(d, case, r, review)
    expected = tables(r)
    generated = (d/"generated.bin").read_bytes()
    need((d/"initial.bin").read_bytes() == bytes(mem.BOOT_TABLES)
         and generated == expected, "wrong table initialization or generation")
    coverage = tcg.probe.validate_tables(generated, r["root"], r["pa"], mem.WINDOW)
    bootstrap(generated, r["root"], r["pa"])
    inj = fault(case, r, expected)
    need(read(d/"fault.json") == inj, "wrong fault injection")
    start = r["args"]-r["pa"]
    args = image[start:start+tcg.RECORD+25]
    frame = bytearray(plane)
    if inj:
        if case == "truncated_root":
            struct.pack_into("<Q", args, inj["address"]-r["args"], inj["new"])
        else:
            struct.pack_into("<Q", expected, inj["address"]-r["root"], inj["new"])
        stores = 0
        observation = None
    else:
        payload = faults.record(r["root"], label)
        args[tcg.RECORD:] = payload
        stores = faults.render(frame, payload)
        tile = decode.inspect(d/"terminal.bgrx", label)
        need(bytes.fromhex(tile["raw"])+b"\x30" == payload and
             tile["entry"]["bootstrap_pagetables"] == r["root"], "wire or x25 drift")
        linked = placement.derive(tile["entry"]["bootstrap_pagetables"], review, r["pa"])
        need(linked["inferred_window_pa"] == hex(base) and
             linked["inferred_entry_pa"] == pcs["start"], "wire placement")
        observation = dict(entry=tile["entry"], crc16=tile["crc16"], trailer=tile["trailer"])
    need((d/"final.bin").read_bytes() == expected and (d/"args.bin").read_bytes() == args,
         "table or record differs from prediction")
    need((d/"terminal.bgrx").read_bytes() == frame, "unexpected terminal frame")
    return dict(pcs=pcs, stop="REJECT" if inj else "PARK", generated=coverage,
                scratch=args[tcg.RECORD:].hex(), expected_pixel_stores=stores,
                observation=observation, frame_sha256=digest(frame))


def receipt(folder, inp):
    base, dram, label, names = profile(inp[0])
    need(read(folder/"command.json") == command(inp[0]), "TCG command drift")
    stats = read(folder/"budget.json")
    budget_check(stats)
    files = {}
    for path in sorted(folder.rglob("*")):
        need(not path.is_symlink(), "redirected evidence")
        if path != folder/"result.json" and not path.is_dir():
            need(path.is_file() and path.stat().st_size <= 800*600*4, "oversized or non-file evidence")
            files[path.relative_to(folder).as_posix()] = digest(path.read_bytes())
    cases = {case: verify_case(folder/case, case, inp) for case in names}
    return dict(status="TCG_SPARSE_HIGH_PA_LOGGER_ONLY", kernel_sha256=pin.KERNEL, files=files,
                label=hex(label), addresses={key: hex(v) for key, v in inp[0].items()},
                host_budget=stats, guest_ram_bytes=dram, window_pa=hex(base), cases=cases,
                loaded_range_hashes=read(folder/"control/loaded.json"), physical_handoff="HOLD",
                uefi=False, scanout=False, arm_init=False, mmu=False, board_allocation=False,
                scope="Direct TCG, synthetic contiguous RAM and VM label. Stop before each terminal WFE.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--crossing", action="store_true", help="carry PA[32] across a 4 GiB boundary")
    args = parser.parse_args()
    folder = (args.capture or args.replay).absolute()
    result = folder/"result.json"
    if args.capture:
        need(not args.sha256, "hash is for replay only")
        budget()
        inp = prepare(crossing=args.crossing)
        collect(folder, inp)
        report = receipt(folder, inp)
        tcg.probe.emit(result, report)
    else:
        need(args.sha256 and not folder.is_symlink() and not result.is_symlink(), "pin the replay")
        pinned = json.loads(mem.sealed(result, args.sha256))
        report = receipt(folder, prepare(crossing=args.crossing))
        need(pinned == report, "receipt mismatch")
        mem.sealed(result, args.sha256)
    print(json.dumps(dict(cases=report["cases"], host=report["host_budget"]), indent=2))
    print("Receipt SHA-256", digest(result.read_bytes()))


if __name__ == "__main__":
    main()
