"""Direct diskless TCG observations before the first arm_init instruction.

Only the two existing, complete standalone kernels are accepted. No EFI,
ADT, physical framebuffer, guest disks, injected exceptions or patches.
"""
import argparse
import json
from pathlib import Path
import struct
import tempfile

from board_entry_memory import check as mem, prelog
from board_entry_memory.check import need
from bootstrap_trace import early, faults, sparse
from bootstrap_trace.verify import digest
from build_host.isa_compat import mmu
from entry_telemetry import tcg

KERNELS = {"ordinary": (mem.KERNEL, mem.KERNEL_SHA),
           "strict": (mem.WORK/"enforced/52137415235/mach.opd2511.standalone", mmu.STRICT[2])}
BASES = {"high": sparse.BASE, "carry": sparse.CROSSING}
QEMU = Path("/usr/bin/qemu-system-aarch64")
QEMU_SHA = "b488eab6024f00b2485256042f7d817732b8fc280f8d0a01b8728cb604699ad5"
REGS = ("pc", "sp", "cpsr", "VBAR", "SCTLR", "TCR_EL1", "TTBR0_EL1", "TTBR1_EL1", "ESR_EL1")
SCTLR = 0xfc54793d
VECTOR_BYTES = 16*128
REPORT_SHA = "199529fd12e43dc019d24a4dabb090eb43c3fc38ae86623aa8d72d22ca096ffa"
REGISTERS = {
    "ordinary-carry": "b172101df57118a0781c35af882b770aa7e1588f4dad51f7cbd76d194ec43fae",
    "ordinary-high": "92630cab368de947fcc89a979f3a3e8c5888b47616d3582927446e3160efaeb8",
    "strict-carry": "e66ba42fa2d673c767daceaa46a9d0abb9a528071eb0193b87adaa61cf4dd509",
    "strict-high": "237bd4a169a8a05ed80ced74a2b6fd74ca342c8f673b1d9cf8f2c922212e6cc7",
}


def stops(plan, pa, image):
    """Validate the linked sites separately in each build before using relative offsets."""
    first, tcr = plan["offsets"]["_start_first_cpu"], plan["tcr_write_offset"]
    sites = {first+0x18: 0xd518c000, first+0x48: 0xd50041bf, first+0x4c: 0x9100001f,
             first+0x60: 0xd50040bf, first+0x64: 0x9100001f, tcr: 0xd5182041,
             tcr+0xa0: 0xd518c000, tcr+0x15c: 0xd5033fdf, tcr+0x170: 0xd5181000,
             tcr+0x174: 0xd5033fdf, tcr+0x1a8: 0xd65f03c0}
    need(all(struct.unpack_from("<I", image, off)[0] == op for off, op in sites.items()),
         "cold path instruction identity")
    first += pa
    tcr += pa
    return dict(first=first, before_low=first+0x18, low=first+0x1c, exception_sp=first+0x50,
                interrupt_sp=first+0x68, before_tcr=tcr, after_tcr=tcr+4, before_high=tcr+0xa0,
                high=tcr+0xa4, before_sync=tcr+0x15c, high_synced=tcr+0x160,
                before_enable=tcr+0x170, after_enable=tcr+0x174, enabled_synced=tcr+0x178,
                before_ret=tcr+0x1a8, arm_init=plan["symbols"]["_arm_init"])


def placed(file, sha, placement):
    """Construct one unmodified standalone payload and its empty-tree arguments."""
    plan = early.plan(file, sha)
    info = mem.inspect_kernel(file, sha)
    data = mem.sealed(file, sha)
    seed, arg, image = tcg.probe.load_image(data, {"image_base": hex(mem.LINK)}, None,
                                           False, False, dram_size=sparse.DRAM)
    base = BASES[placement]
    pa = base + mem.PREFIX
    delta = arg-seed
    need(seed == sparse.BASE+mem.PREFIX, "seed PA")
    if pa != seed:
        struct.pack_into("<Q", image, delta+16, pa)
        struct.pack_into("<Q", image, delta+32, pa+len(image))
    cfg = mem.check_boot_args(info, base, pa+delta, image[delta:delta+mem.ARGS_BYTES], 0)
    need(cfg["top_offset"] == len(image), "loaded image extent")
    off = plan["offsets"]
    r = dict(pa=pa, args=pa+delta, root=pa+off["_bootstrap_pagetables"], entry=pa+off["__start"])
    if placement == "carry":
        need(r["root"]+mem.BOOT_TABLES < base+mem.BLOCK < r["entry"], "crossing profile")
    need(base+mem.SPAN <= faults.GUEST+sparse.profile(r).dram, "RAM window")
    areas = dict(low=(off["_LowExceptionVectorBase"], VECTOR_BYTES),
                 high=(plan["symbols"]["_ExceptionVectorsBase"]-mem.LINK, VECTOR_BYTES),
                 args=(delta, mem.ARGS_BYTES), arm_init=(off["_arm_init"], 16))
    for stack in ("_intstack", "_excepstack"):
        start, end = off[stack], off[stack+"_top"]
        need(end-start == 16384 and start % mem.PAGE == 0 and not any(image[start:end]), "stack area")
        areas[stack] = (start, end-start)
    need(all(struct.unpack_from("<I", image, areas["low"][0]+128*i)[0] == 0x14000000
             for i in range(16)), "physical vector entries")
    return plan, r, image, areas


def prepare(build, placement):
    plan, r, image, areas = placed(*KERNELS[build], placement)
    areas["enable"] = (plan["tcr_write_offset"]+0x170, 0x3c)
    return plan, r, image, areas, stops(plan, r["pa"], image)


def command(r):
    # Reuse sparse's no-reserve memory backend. Remove the logger's display loader.
    cmd = sparse.command(r)
    second = cmd.index("-device", cmd.index("-device")+1)
    need(cmd[second+1].startswith("loader,file=plane.bgrx,"), "unexpected second device")
    del cmd[second:second+2]
    cmd[0] = str(QEMU)
    cmd[cmd.index("-cpu")+1] = "max,lpa2=off"
    return cmd


def mappings(r, areas, table):
    """Check the physical block and the kernel alias at every covered page boundary."""
    need(table == sparse.tables(r), "generated descriptors")
    root, pa = r["root"], r["pa"]
    def word(at):
        need(root <= at <= root+len(table)-8 and not at % 8, "table pool")
        return struct.unpack_from("<Q", table, at-root)[0]
    result = {}
    for name, (off, size) in areas.items():
        ends = {off, off+size-1, *range((off+mem.PAGE-1) & -mem.PAGE, off+size, mem.PAGE)}
        for delta in ends:
            for start, ttbr in ((pa, root), (mem.LINK, root+mem.PAGE)):
                address = start+delta
                parent = word(ttbr + 8*((address >> 30) & 511))
                need(parent & 4095 == 3, "L1 table")
                leaf = word((parent & -4096)+8*((address >> 21) & 511))
                output_mask = (1 << 40)-mem.BLOCK
                need(leaf & ~output_mask == prelog.LEAF
                     and (leaf & output_mask)+(address % mem.BLOCK) == pa+delta, "L2 mapping")
        result[name] = dict(pa=pa+off, kva=mem.LINK+off, size=size)
    return result


def validate(plan, r, pcs, regs):
    need(set(regs) == set(pcs), "stop set")
    need(plan["startup_writes_oslar"], "unexpected prologue")
    order = list(pcs)
    off = plan["offsets"]
    low = r["pa"]+off["_LowExceptionVectorBase"]
    high = plan["symbols"]["_ExceptionVectorsBase"]
    sp0 = mem.LINK+off["_intstack_top"]
    sp1 = mem.LINK+off["_excepstack_top"]
    for index, name in enumerate(order):
        row = regs[name]
        def since(label):
            return index >= order.index(label)
        need(row["pc"] == pcs[name] and row["ESR_EL1"] == 0, "PC or exception "+name)
        need(row["cpsr"] & 0x3cf == (0x3c4 if since("interrupt_sp") else 0x3c5), "mode "+name)
        if since("low"):
            need(row["VBAR"] == (high if since("high") else low), "VBAR "+name)
        if name == "exception_sp":
            need(row["sp"] == sp1, "exception SP")
        if since("interrupt_sp"):
            need(row["sp"] == sp0 and row["SP_EL1"] == sp1, "banked stacks "+name)
        if since("after_tcr"):
            need(row["TCR_EL1"] == plan["boot_tcr"], "TCR "+name)
        if since("before_high"):
            need((row["TTBR0_EL1"], row["TTBR1_EL1"]) ==
                 (r["root"], r["root"]+mem.PAGE), "roots "+name)
        if since("after_enable"):
            need(row["SCTLR"] == SCTLR, "enabled SCTLR "+name)
        else:
            need(not row["SCTLR"] & 0x1005, "unexpected M/C/I "+name)
    need(regs["before_low"]["x0"] == low and regs["before_high"]["x0"] == high
         and regs["before_enable"]["x0"] == SCTLR, "system register inputs")
    for label in ("before_ret", "arm_init"):
        need(regs[label]["x0"] == mem.LINK+r["args"]-r["pa"]
             and regs[label]["x30"] == pcs["arm_init"], "arm_init arguments")
    # After the observed ISB and through the MSR, translation is still off.
    limit = faults.GUEST+sparse.profile(r).dram
    need(all(addr >= limit for addr in (high, mem.LINK+off["_intstack"], mem.LINK+off["_excepstack"])),
         "high VA classification")
    return dict(first_synced_high_vbar_pc=pcs["high_synced"], enable_pc=pcs["before_enable"],
                high_addresses_outside_guest_ram=True, exception_recovery_proven=False,
                high_vectors_while_mmu_off=True, high_stacks_while_mmu_off=True,
                arm_init_instruction_executed=False, physical_handoff="HOLD")


def aliases(g, r, image, areas):
    """A stopped debugger read is distinct from an EL1 instruction or a stack write."""
    report = {}
    for name, (off, size) in areas.items():
        expected = image[off:off+size]
        need(len(expected) == size, "expected range")
        for start in (r["pa"], mem.LINK):
            for n in range(0, size, 512):
                count = min(size-n, 512)
                need(g.memory(start+off+n, count) == expected[n:n+count], "translated read "+name)
        report[name] = digest(expected)
    return report


def capture(dest, build, placement):
    plan, r, image, areas, pcs = prepare(build, placement)
    dest.mkdir()
    regs = {}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d/"payload.bin").write_bytes(image)
        cmd = command(r)
        with faults.guest(d, dest, command=cmd) as (q, g):
            need(q.call("query-kvm")["enabled"] is False and
                 q.call("query-memory-size-summary") == {"base-memory": sparse.profile(r).dram,
                                                         "plugged-memory": 0}, "guest configuration")
            g.write64("x0", r["args"])
            g.write64("pc", r["entry"])
            for name, pc in pcs.items():
                g.until(pc)
                row = {key: g.read(key) for key in REGS}
                if name in ("before_low", "before_high", "before_enable", "before_ret", "arm_init"):
                    row["x0"] = g.read("x0")
                if name in ("before_ret", "arm_init"):
                    row["x30"] = g.read("x30")
                if row["cpsr"] & 15 == 4:
                    row["SP_EL1"] = g.read("SP_EL1")
                regs[name] = row
                if name == "before_high":
                    table = tcg.dump(q, dest/"tables.bin", r["root"], mem.BOOT_TABLES)
                    mappings(r, areas, table)
                elif name in ("enabled_synced", "arm_init"):
                    reads = aliases(g, r, image, areas)
                    if name == "enabled_synced":
                        translated = reads
                    else:
                        need(reads == translated and tcg.dump(q, d/"after.bin", r["root"],
                             mem.BOOT_TABLES) == table, "table or alias drift")
            tcg.probe.emit(dest/"registers.json", regs)
            validate(plan, r, pcs, regs)
    need((dest/"tcg.log").read_bytes() == b"", "guest diagnostic")
    tcg.probe.emit(dest/"inputs.json", dict(kernel=plan["kernel_sha256"], image=digest(image),
                                           qemu=QEMU_SHA, command=cmd, aliases=translated))


def replay(dest, build, placement):
    plan, r, image, areas, pcs = prepare(build, placement)
    saved = json.loads((dest/"inputs.json").read_bytes())
    need(saved == dict(kernel=plan["kernel_sha256"], image=digest(image), qemu=QEMU_SHA,
                       command=command(r), aliases={n: digest(image[a:a+b]) for n, (a, b) in areas.items()}),
         "recorded fixture identity")
    need((dest/"tcg.log").read_bytes() == b"", "guest diagnostic")
    table = (dest/"tables.bin").read_bytes()
    ranges = mappings(r, areas, table)
    regs = json.loads((dest/"registers.json").read_bytes())
    result = validate(plan, r, pcs, regs)
    return dict(kernel_sha256=plan["kernel_sha256"], tables_sha256=digest(table),
                stops=len(regs), entry_pa=r["entry"], arm_init_va=pcs["arm_init"],
                aliases=ranges, startup_writes_oslar=plan["startup_writes_oslar"], **result)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--capture", action="store_true", help="new diskless TCG cases under the memory cap")
    args = cli.parse_args()
    folder = args.folder.resolve()
    if args.capture:
        sparse.budget()
        need(digest(QEMU.read_bytes()) == QEMU_SHA, "TCG binary drift")
        folder.mkdir()
    results = {}
    for build in KERNELS:
        for placement in BASES:
            label = build+"-"+placement
            if args.capture:
                capture(folder/label, build, placement)
            results[label] = replay(folder/label, build, placement)
    if args.capture:
        tcg.probe.emit(folder/"budget.json", sparse.budget())
    sparse.budget_check(json.loads((folder/"budget.json").read_bytes()))
    print(json.dumps(results, indent=2, sort_keys=True))
