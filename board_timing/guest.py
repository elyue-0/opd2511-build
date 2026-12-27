"""Offline ArmVirt counter evidence from three archived, symbol-bound traces."""
import json
from pathlib import Path
import sys

from board_entry_memory import check as mem
from physical.check import need, read

ROOT = Path(__file__).resolve().parents[1]
need((ROOT/"adt/out").is_dir(), "missing archived ADT lab outputs")
sys.path.insert(0, str(ROOT/"adt"))
import advance
from fileset import audit_collection
from verify_advance import Saved
from chain import timebase
from offline.cpu_contract.trace import CpuTrace
from platform_lab import irq

TWO = "stock/pair-1weyw4v7"
FOUR = "root-prelink/apfs-zeiwmyax"
TRACES = {
    "test-y3uvt0dm": (TWO, "4d0a8a42dc3f23c2996118ea31d9a21fd9d5c2249f37dc07babf880916587360"),
    "test-5dbunzfm": (FOUR, "ba30e40cf1e86be65b9cd3b8eff18c91c9232493ea9e0c5f1b5a10ca2a826725"),
    "test-3ljw3elo": (FOUR, "496a9b66f7aa0ab85e2c5532bc557c884780546d245a716950dffd5196f1cb55"),
}


def symbols(path, digest):
    data = mem.sealed(path, digest)
    meta, _ = audit_collection(path, data)
    cpu = CpuTrace(data, meta)
    syms = timebase.addresses(data, meta)
    timer = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=("_timer_intr",))
    return cpu, syms, timer["_timer_intr"]


def replay(name):
    origin, receipt = TRACES[name]
    folder = ROOT/"chain"/name
    result = read(folder/"result.json", receipt)
    need(result["physical_handoff"] == "HOLD" and not result["boot_demonstrated"]
         and result["fileset"] and result["cntfrq_hz"] == 19_200_000, "wrong archived scope")

    def raw(filename):
        return mem.sealed(folder/filename, result["files"][filename])

    follow = result["root_follow"]
    stages = json.loads(raw("root-stages.json"))["stages"]
    need(stages == follow["stages"] and follow["stop"] == irq.TIMER, "capture stage drift")
    irq.verify(follow, stages[stages.index(irq.MATCH):])
    cpu, syms, timer_pc = symbols(mem.WORK/origin/"kernel.macho", result["kernel_sha256"])
    advance.configure_ram(result["guest_ram_bytes"])
    scaled = name == "test-5dbunzfm"
    mode = "scaled24" if scaled else "native19"
    target = 24_000_000 if scaled else 19_200_000
    scale = [5, 4] if scaled else [1, 1]
    args, tree = raw("boot_args.bin"), raw("qemu.adt")
    need(int.from_bytes(args[0x68:0x6c], "little") == len(tree), "guest ADT extent")
    line, terminator, _ = args[0x6c:0x46c].partition(b"\0")
    need(terminator, "unterminated boot command line")
    options = [v for v in line.split() if b"timebase" in v]
    need(len(args) == 0x480 and result["timebase"] == mode and
         options == ([b"timebase-hz=24000000"] if scaled else []), "guest timebase option")
    actual = {}
    for stage, pc in (("cpu_map", cpu.sites["cpu_map"]), ("cpu_wake", cpu.sites["cpu_wake"]),
                      ("cpu_rtclock", cpu.delayed["cpu_rtclock"]), (irq.TIMER, timer_pc)):
        regs = {k: int(v, 0) for k, v in json.loads(raw(stage+".json")).items()}
        need(regs["pc"] == pc, "wrong original symbol: "+stage)
        witness = Saved(json.loads(raw(stage+"-translations.json")), regs)
        if stage != irq.TIMER:
            driver = cpu._sample(witness)
            need(driver == follow["service"]["events"][stage]["driver"], "ArmCpu RAM mismatch")
            actual[stage] = driver
        if stage in ("cpu_rtclock", irq.TIMER):
            row = timebase.sample(witness, syms, regs["cpsr"])
            need(row == follow["samples"][stage]["timer"], "clock RAM mismatch")
            need(row["reported_hz"] == row["dec"] == target and row["scale"] == scale
                 and row["apb"] == 24_000_000 and row["cpu"] == 1_000_000_000,
                 "guest clock scaling disagreement")
    d = actual["cpu_rtclock"]
    need(actual["cpu_map"]["timer_irqs"] == actual["cpu_wake"]["timer_irqs"] == 0
         and d["timer_irqs"] == row["timer_irqs"] == 1
         and d["counter_hz"] == result["cntfrq_hz"] and d["boot_mpidr_low"] == 0x80000000
         and d["frame_offset_typer_low"] == [0, 0x01000011]
         and d["stride_override"] == 0 and d["irq_id"] == 27, "wrong VM timer profile")
    return tree, dict(name=name, kernel_sha256=result["kernel_sha256"],
        target_hz=target if scaled else 0, pe_hz=target, scale=scale,
        driver_counter_hz=d["counter_hz"], stride_override=d["stride_override"],
        apb_hz=row["apb"], cpu_hz=row["cpu"], virtual_intid=d["irq_id"],
        frame_offset_typer_low=d["frame_offset_typer_low"], enable_mask=d["gic_boot"][1],
        timer_irqs=d["timer_irqs"], boot_mpidr=d["boot_mpidr_low"])
