"""Diskless EL1 run of an independently assembled, unlinked XNU startup fragment.

The sparse fixture has no executable kernel body, bootloader or device protocol.
Only the measured helper, header, vectors, C target prefix and arguments are
copied into a zero-filled arena alongside the separately compiled object.
"""
import argparse
import json
import struct
from pathlib import Path
import tempfile

from . import cold_stacks as src, transition as t
from .transition import digest, faults, mem, need, sparse, tcg

# Stopped PCs within the compiled text, before the instruction at each offset.
POINTS = dict(first=4, low_synced=0x20, exception_pa=0x4c, stacks_pa=0x5c, tcr=0x240,
              select_map=0x2bc, select_vector=0x2d0, kept_low=0x2e8, before_mmu=0x3b4,
              mmu_synced=0x3bc, cold_return=0x3e0, bias=0x3e4, exception_kva=0x3f0,
              stacks_kva=0x3f8, install_high=0x408, high_synced=0x410, ret=0x418)
STEP = {"select_vector": "select_map", "kept_low": "select_vector", "bias": "cold_return"}
NO_MMU = 0xc50838


def fixture(normal, staged, build, placement):
    # Read only the measured ranges after checking the original image.
    meta = mem.inspect_kernel(*t.KERNELS[build])
    link = src.linked_kernel(build, normal)
    src.control(normal, link)
    src.verify_objects(normal, staged)
    syms = link.symbols
    p = dict(offsets=meta["offsets"], symbols=syms, boot_tcr=int(meta["boot_tcr"], 16),
             kernel_sha256=meta["sha256"])
    cfg = mem.layout(meta, 0)
    base = t.BASES[placement]
    pa = base+mem.PREFIX
    delta = cfg["boot_args_offset"]
    r = dict(pa=pa, args=pa+delta, root=pa+p["offsets"]["_bootstrap_pagetables"],
             entry=pa+p["offsets"]["__start"])
    need(base+mem.SPAN <= faults.GUEST+sparse.profile(r).dram, "guest placement")
    if placement == "carry":
        need(r["root"]+mem.BOOT_TABLES < base+mem.BLOCK < r["entry"], "carry layout")
    body = src.resolve(staged, syms)
    first, entry = syms[src.FIRST]-mem.LINK, syms["__start"]-mem.LINK
    need(syms["__mh_execute_header"] == mem.LINK and r["entry"] == pa+entry, "entry relationship")
    helper = syms["_set_mmu_ttb"]
    function = link.read(src.EXEC, helper, 16)
    need(function == src.compare.words(0xd5033b9f, 0xd5182000, 0xd5033fdf, 0xd65f03c0), "TTBR0 helper")
    # Build a fresh, intentionally incomplete test arena. Never overlay a kernel.
    areas = dict(enable=(first+0x3b4-4, len(body)-0x3b4), args=(delta, mem.ARGS_BYTES))
    parts = [(0, link.raw[:64]), (entry, body[:4]), (first, body[4:]), (helper-mem.LINK, function)]
    for key, name, size in (("low", "_LowExceptionVectorBase", t.VECTOR_BYTES),
                            ("high", "_ExceptionVectorsBase", t.VECTOR_BYTES), ("arm_init", "_arm_init", 16)):
        areas[key] = (syms[name]-mem.LINK, size)
        parts.append((syms[name]-mem.LINK, link.read(src.EXEC, syms[name], size)))
    for name in ("_intstack", "_excepstack"):
        start = syms[name]-mem.LINK
        need(syms[name+"_top"]-syms[name] == 16384 and start % mem.PAGE == 0, "stack range")
        areas[name] = (start, 16384)
    del link
    image = bytearray(cfg["top_offset"])
    last = 0
    for off, data in sorted(parts):
        need(last <= off < off+len(data) <= delta, "fragment extents")
        last = off+len(data)
        image[off:last] = data
    struct.pack_into("<HHI4Q", image, delta, 2, 2, 0, mem.LINK, pa, mem.WINDOW, pa+len(image))
    struct.pack_into("<Q", image, delta+0x478, mem.WINDOW)
    mem.check_boot_args(meta, base, r["args"], image[delta:delta+mem.ARGS_BYTES], 0)
    origin = pa+first-4
    pcs = {k:origin+v for k, v in POINTS.items()}
    pcs["arm_init"] = syms["_arm_init"]
    return p, r, image, areas, pcs


def validate(p, r, pcs, regs, *, initial_sctlr=NO_MMU):
    need(initial_sctlr & 0x1005 == 0, "initial MMU and caches")
    need(set(regs) == set(pcs), "stop set")
    order = list(pcs)
    off = p["offsets"]
    low = r["pa"]+off["_LowExceptionVectorBase"]
    high = p["symbols"]["_ExceptionVectorsBase"]
    for i, name in enumerate(order):
        row = regs[name]
        def since(key):
            return i >= order.index(key)
        need(row["pc"] == pcs[name] and row["ESR_EL1"] == 0, "control flow "+name)
        sp1_active = not since("stacks_pa") or name == "exception_kva"
        need(row["cpsr"] & 0x3cf == (0x3c5 if sp1_active else 0x3c4), "SP selection "+name)
        if since("low_synced"):
            need(row["VBAR"] == (high if since("high_synced") else low), "vector base "+name)
        need(row["SCTLR"] == (t.SCTLR if since("mmu_synced") else initial_sctlr), "translation "+name)
        top1 = (mem.LINK if since("exception_kva") else r["pa"])+off["_excepstack_top"]
        top0 = (mem.LINK if since("stacks_kva") else r["pa"])+off["_intstack_top"]
        if since("exception_pa"):
            need(row["sp" if sp1_active else "SP_EL1"] == top1, "exception stack "+name)
        if since("stacks_pa"):
            need(row["SP_EL0" if sp1_active else "sp"] == top0, "interrupt stack "+name)
        if since("select_map"):
            need(row["x21"] == 0 and row["TTBR0_EL1"] == r["root"]
                 and row["TTBR1_EL1"] == r["root"]+mem.PAGE and row["TCR_EL1"] == p["boot_tcr"],
                 "cold translation roots "+name)
        if name in ("ret", "arm_init"):
            need(row["x30"] == pcs["arm_init"] and row["x0"] == mem.LINK+r["args"]-r["pa"],
                 "cold C transfer")
    need(regs["install_high"]["x0"] == high, "high vector input")


def run(folder, inp):
    p, r, image, areas, pcs = inp
    folder.mkdir()
    regs = {}
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        with (work/"payload.bin").open("xb") as out:
            zero = bytes(mem.PAGE)
            for off in range(0, len(image), mem.PAGE):
                page = image[off:off+mem.PAGE]
                if page != zero:
                    out.seek(off)
                    out.write(page)
            out.truncate(len(image))
        with faults.guest(work, folder, command=t.command(r)) as (q, g):
            need(not q.call("query-kvm")["enabled"] and
                 q.call("query-memory-size-summary") == {"base-memory": sparse.profile(r).dram,
                                                         "plugged-memory": 0}, "machine")
            g.write64("x0", r["args"])
            g.write64("pc", r["entry"])
            previous = None
            for name, pc in pcs.items():
                if name in STEP:
                    need(previous == STEP[name], "branch source")
                    g.step()
                    need(g.read("pc") == pc, "wrong cold branch")
                else:
                    g.until(pc)
                previous = name
                row = {k:g.read(k) for k in t.REGS}
                bank = "SP_EL0" if row["cpsr"] & 1 else "SP_EL1"
                row[bank] = g.read(bank)
                if len(regs) >= list(pcs).index("select_map"):
                    row["x21"] = g.read("x21")
                if name in ("install_high", "ret", "arm_init"):
                    row["x0"] = g.read("x0")
                if name in ("ret", "arm_init"):
                    row["x30"] = g.read("x30")
                regs[name] = row
                if name == "kept_low":
                    table = tcg.dump(q, folder/"tables.bin", r["root"], mem.BOOT_TABLES)
                    t.mappings(r, areas, table)
                if name in ("mmu_synced", "high_synced", "arm_init"):
                    t.aliases(g, r, image, areas)
            need(tcg.dump(q, work/"final.bin", r["root"], mem.BOOT_TABLES) == table, "root change")
            tcg.probe.emit(folder/"registers.json", regs)
            validate(p, r, pcs, regs)
    tcg.probe.emit(folder/"fixture.json", dict(image=digest(image), kernel=p["kernel_sha256"],
                                               qemu=t.QEMU_SHA, command=t.command(r)))


def replay(folder, inp):
    p, r, image, areas, pcs = inp
    need((folder/"tcg.log").read_bytes() == b"", "guest diagnostic")
    need(json.loads((folder/"fixture.json").read_bytes()) ==
         dict(image=digest(image), kernel=p["kernel_sha256"], qemu=t.QEMU_SHA, command=t.command(r)),
         "fragment fixture drift")
    table = (folder/"tables.bin").read_bytes()
    t.mappings(r, areas, table)
    source = (folder/"registers.json").read_bytes()
    validate(p, r, pcs, json.loads(source))
    return dict(registers_sha256=digest(source), stops=len(pcs), table_sha256=digest(table),
                low_through_mmu_sync=True, high_after_stacks=True, arm_init_target=hex(pcs["arm_init"]),
                arm_init_executed=False, physical_handoff="HOLD")


def review(folder, capture=False):
    if capture:
        sparse.budget()
        need(digest(t.QEMU.read_bytes()) == t.QEMU_SHA, "TCG identity")
        folder.mkdir()
    with tempfile.TemporaryDirectory() as temp:
        objects = src.objects(Path(temp))
    results = src.review(*objects)
    cases = {}
    for label in t.REGISTERS:
        inp = fixture(*objects, *label.split("-"))
        if capture:
            run(folder/label, inp)
        cases[label] = replay(folder/label, inp)
        del inp
    if capture:
        tcg.probe.emit(folder/"budget.json", sparse.budget())
    sparse.budget_check(json.loads((folder/"budget.json").read_bytes()))
    return results | dict(cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--capture", action="store_true")
    args = cli.parse_args()
    print(json.dumps(review(args.folder.resolve(), args.capture), indent=2, sort_keys=True))
