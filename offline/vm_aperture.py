"""Audit the recorded arm_vm_init handoff and sampled physical extents after it.

Run from build-ci with the same arguments and local inputs as chain/verify_saved.py.
Only previously recorded ArmVirt scanout runs with explicit allocations qualify.
This does not enumerate unobserved mappings or authorize a board allocation.
"""
import argparse
from contextlib import redirect_stdout
from dataclasses import dataclass
import hashlib
import json
import re
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "board")]
from audit import parse_adt
from chain.verify_saved import verify
from physical.check import BLOCK, LINK, PAGE, WINDOW, need


@dataclass(frozen=True)
class Window:
    pa: int
    args: int
    top: int
    video: int
    pixels_end: int
    gaps: tuple
    span: int = WINDOW

    @property
    def mapped_end(self):
        # The initial L2 blocks start before physBase. The last few pages of
        # memSize are owned but not accessible through the bootstrap mapping.
        return (self.pa & -BLOCK) + self.span

    def table(self, stage, page):
        limit = self.mapped_end if stage == "vm_return" else self.pa + self.span
        need(self.top + PAGE <= page <= limit - PAGE, "table outside post-image space")

    def leaf(self, stage, key, part):
        """Check the entire block selected by each already replayed descriptor path."""
        va, pa = (int(part[k], 16) for k in ("va", "pa"))
        depth = len(part["path"])
        need(depth in (1, 2, 3), "table depth")
        size = 1 << (39 - 9 * depth)  # L1, L2, L3 with a 4 KiB granule
        begin = pa & -size
        end = begin + size
        if key in ("vc.first", "vc.last"):
            expected = self.video if key == "vc.first" else self.pixels_end - 32
            need(stage in ("_panic", "_bsd_init", "_trust_cache_runtime_init") and size == PAGE
                 and part["size"] == 32 and pa == expected,
                 "unexpected display extent")
            return "video", begin, end
        need(self.pa <= begin and end <= self.pa + self.span, "leaf outside managed space")
        if key == "platform.chrp":
            need(stage == "chrp_image" and size == PAGE and self.args + PAGE <= begin
                 and end <= self.top and va - LINK == pa - self.pa, "CHRP outside the ADT")
            return "adt", begin, end
        if key in ("root.fsentry","root.newnode"):
            expected = ("_vfs_fsadd",64) if key=="root.fsentry" else ("_vfstable_add",96)
            need((stage,part["size"])==expected and size==PAGE and self.top + 2*PAGE <= begin
                 and not LINK <= va < LINK + self.top - self.pa, "VFS request outside dynamic storage")
            return "dynamic", begin, end
        if key in ("init.devfs","init.root_out"):
            expected = ("init_devfs",5) if key=="init.devfs" else ("init_root_ret",8)
            need((stage,part["size"])==expected and size==PAGE and self.top+2*PAGE<=begin
                 and not LINK<=va<LINK+self.top-self.pa, "init local outside stack storage")
            return "dynamic", begin, end
        if key == "tc.cdhash" or (key.startswith("pid1.") and key not in ("pid1.callsite", "pid1.format")):
            widths = {"arguments": 40, "namespace": 4, "code": 8, "ip_flags": 4,
                      "ip_mac_return": 4, "ip_cs_error": 8, "imgp": 8, "imgp_again": 8,
                      "proc": 8, "proc_again": 8, "kill_reason": 8, "signal_errno": 8,
                      "fp0": 8, "fp1": 8, "fp2": 8, "fp3": 8}
            if key == "tc.cdhash":
                need(re.fullmatch(r"tc_query_[0-9]{2}",stage) and part["size"] == 20,
                     "unexpected digest observation")
            else:
                need(stage == "_panic" and widths.get(key[5:]) == part["size"], "unexpected exec field")
            need(size == PAGE and self.top+2*PAGE <= begin and
                 not LINK <= va < LINK+self.top-self.pa, "PID 1 field outside dynamic kernel storage")
            return "dynamic", begin, end
        if key=="md.oflags":
            need(stage=="md_find_ret" and part["size"]==4 and size==PAGE and self.top+2*PAGE<=begin
                 and not LINK<=va<LINK+self.top-self.pa,"root output flags outside stack storage")
            return "dynamic", begin, end
        if key in ("varargs", "vc.characters", "panic_message", "panic_message_tail"):
            console = key == "vc.characters" and stage in ("_bsd_init", "_trust_cache_runtime_init")
            need((stage == "_panic" or console) and self.top + 2 * PAGE <= begin
                 and not LINK <= va < LINK + self.top - self.pa, "dynamic leaf aliases image or roots")
            return "dynamic", begin, end
        # All other sampled addresses in this profile are unslid kernel data
        # or instructions, including the in-image log buffers.
        need(end <= self.args and va - LINK == pa - self.pa, "static image mapping drift")
        need(all(end <= lo or hi <= begin for lo, hi in self.gaps), "leaf overlaps KC gap")
        return "image", begin, end


def check_boot(boot, tree, report, symbols, regs, gaps):
    """arm/arm_init.c copies the input, then passes the copy to PE and VM."""
    need(report.get("scanout") and "reservation" in report, "need explicit scanout reservation")
    link, pa, span, top = struct.unpack_from("<4Q", boot, 8)
    video, _, stride, _, height, _ = struct.unpack_from("<6Q", boot, 0x28)
    pointer, length = struct.unpack_from("<QI", boot, 0x60)
    args = int(report["args_pa"], 16)
    from platform_lab import ram
    chosen = tree["/chosen"]
    fixture = ram.enabled(report)
    extent, mapping = WINDOW, {}
    if fixture:
        origin = ram.origin_for(report)
        size, extent = ram.size_for(origin), ram.window_for(origin)
        mapping = {"RAMDisk":struct.pack("<QQ",ram.RD_PA,size)}
        need(pa==ram.BOOT_PA and top == ram.RD_PA + size and
             args+PAGE+length <= ram.RD_PA and report["l2_blocks_each"]==extent//BLOCK,
             "unverified RAMDisk bootstrap")
    # The non-SPTM arm_vm_init.c in this profile can exclude pages or adopt
    # additional runs below gPhysBase. Neither mode has an ownership record.
    need({k for k in chosen if k.startswith("darwinboot-memory-")} == {"darwinboot-memory-size"}
         and "darwinboot-loader-inputs" not in chosen
         and tree["/chosen/memory-map"]==mapping
         and not any(k.startswith("/chosen/memory-map/") for k in tree),
         "unsupported chosen memory layout")
    dram, bank, requested = (struct.unpack("<Q", chosen[k])[0]
                             for k in ("dram-base", "dram-size", "darwinboot-memory-size"))
    need(dram == int(report["_gDramBase"], 16) == 0x40000000 and
         bank == int(report["_gDramSize"], 16) == report["guest_ram_bytes"], "DRAM inputs drift")
    need(struct.unpack_from("<QQ", boot, 0x470) == (0, span) and
         span == requested == extent and link == LINK and pa % BLOCK == LINK % BLOCK,
         "managed size or boot flags drift")
    alloc = report["reservation"]  # verified against the after-EBS raw record by verify()
    base = int(alloc["start"], 16)
    need(dram <= base == (pa & -BLOCK) and pa + span == base + alloc["size"] <= dram + bank,
         "allocation does not contain managed span")
    pixels_end = video + stride * height
    need(dram <= video < pixels_end and ((pixels_end + PAGE - 1) & -PAGE) <= base,
         "display overlaps allocation")
    win = Window(pa, args, top, video, pixels_end, tuple((pa + a, pa + b) for a, b in gaps),extent)
    need(pa < args < top and top % 16384 == 0 and top + 2 * PAGE <= win.mapped_end and
         args + PAGE + length <= top and (pointer, length) ==
         (regs["SecureDTInit"]["x0"], regs["SecureDTInit"]["x1"]), "tree or first VM pages drift")
    const = int(symbols["_const_boot_args"], 16)
    pe, vm = regs["PE_init_platform"], regs["arm_vm_init"]
    need(pe["x0"] == vm["x0"] == 0 and pe["x1"] == vm["x1"] == const and
         0 <= const - LINK <= args - pa - len(boot), "wrong boot copy or maxmem override")
    need(all(vm[k] == regs["arm_init_target"][k] for k in ("TTBR0_EL1", "TTBR1_EL1", "TCR_EL1")),
         "early translation regime changed")
    return win


def ramfb(win, serial):
    rows = re.findall(rb"^Ramfb: Framebuffer at (0x[0-9A-Fa-f]+), ([0-9]+) kB, ([0-9]+) pages\r?$",
                      serial, re.M)
    need(len(rows) == 1, "ambiguous framebuffer allocation")
    addr, kib, pages = rows[0]
    size = int(pages) * PAGE
    need(int(addr, 16) == win.video and size == int(kib)*1024 and
         win.pixels_end <= win.video + size <= (win.pa & -BLOCK), "ramfb allocation mismatch")
    return size


def measured_task_stages(report):
    """Bind the additional loader stops to the reviewed recovery route only."""
    if "strict_measurement" not in report or "root_follow" not in report:
        return ()
    from platform_lab.loader_trace import EXPECTED
    from policy_restore.recovery import scope

    scope(report)
    steps = ("init_task", "init_load", "init_path", "init_path_ret", *EXPECTED)
    stages = report["root_follow"]["stages"]
    need(tuple(stages[stages.index("init_task"):]) == steps, "unexpected measured task stages")
    return steps


def sample(win, stage, regs, paths, *, task_ttbr=None, measured=()):
    # arm64/arm_vm_init.c:2333-2355. For these builds with no exclusion
    # table, invalid_tte and cpu_tte are the first two alloc_ptpage calls.
    need(regs["TTBR1_EL1"] == int(paths["root"], 16) == win.top + PAGE, "unexpected VM roots in kernel")
    if task_ttbr is None:
        need(regs["TTBR0_EL1"] == win.top, "unexpected VM roots in bootstrap")
    else:
        # The BSD AST now runs with a different TTBR0. Record the register
        # and bound its base only. No reads through the user translation table.
        task_pa = task_ttbr & ((1 << 48)-1)
        mode = regs["cpsr"] & 0x1f
        if measured:
            allowed = stage in measured and mode == 4
        else:
            allowed = mode in (4, 5) and (stage.startswith("init_") or stage == "_panic" or
                      re.fullmatch(r"tc_(mac|query)_[0-9]{2}(_ret)?", stage))
        need(regs["TTBR0_EL1"] == task_ttbr and task_ttbr >> 48 == 1 and not task_pa % PAGE
             and win.top + 2 * PAGE <= task_pa <= win.pa + win.span - PAGE and allowed,
             "unexpected BSD task root")
    owners, leaves = {}, set()
    chunks = 0
    for key, item in paths["reads"].items():
        if key in ("root.fsentry","root.newnode"):
            need(len(item["pages"])==1 and int(item["pages"][0]["va"],16)==regs["x0"] and
                 regs["x0"] % 8 == 0, "VFS registration parameter")
            if key=="root.fsentry":
                need(regs["x0"]==regs["sp"]+72, "VFS registration stack position")
        for part in item["pages"]:
            chunks += 1
            for level, (addr, _) in enumerate(part["path"]):
                page = int(addr, 16) & -PAGE
                win.table(stage, page)
                prefix = level, int(part["va"], 16) >> (39 - 9 * level)
                need(owners.setdefault(page, prefix) == prefix, "table reused across subtrees")
            leaves.add(win.leaf(stage, key, part))
    # Compare within each stopped snapshot. Later snapshots can reuse pages.
    need(all(not (lo <= page < hi) for page in owners for _, lo, hi in leaves),
         "table also used as sampled data")
    if task_ttbr is not None:
        need(task_pa not in owners and all(not lo<=task_pa<hi for _,lo,hi in leaves),
             "task root aliases sampled kernel memory")
    return chunks, set(owners), leaves


def review(folder, kernel, sha256):
    # Reuse recorded allocation, segment, symbol, GOP and descriptor checks.
    # The original verifier reads local host tools and never starts a guest.
    report = json.loads((folder / "result.json").read_bytes())
    with redirect_stdout(sys.stderr):
        verify(folder, kernel, sha256)

    need(json.loads((folder / "result.json").read_bytes()) == report, "result changed during replay")

    def raw(name):
        data = (folder / name).read_bytes()
        need(hashlib.sha256(data).hexdigest() == report["files"][name], "input changed " + name)
        return data

    def read(name):
        return json.loads(raw(name + ".json"))

    def regs(name):
        return {k: int(v, 16) for k, v in read(name).items()}

    early = {name: regs(name) for name in
             ("arm_init_target", "PE_init_platform", "SecureDTInit", "arm_vm_init")}
    win = check_boot(raw("boot_args.bin"), parse_adt(raw("qemu.adt")),
                     report, read("symbols"), early, read("audit").get("unmapped_ranges", []))
    if "volatile_platform" in report:
        bank = parse_adt(raw("qemu.adt"))["/chosen"]["nvram-proxy-data"]
        payload = raw("qemu.adt")
        actual = read("chrp_image-translations")["reads"]["platform.chrp"]
        need(len(bank) == 8192 and payload.count(bank) == 1 and
             bytes.fromhex(actual["raw"]) == bank and
             int(actual["pages"][0]["pa"], 16) == win.args + PAGE + payload.index(bank),
             "CHRP is not the actual boot tree bank")
    stages = report["advance"]["stages"] + report.get("root_follow",{}).get("stages",[])
    tables, leaves = set(), set()
    chunks = 0
    task_ttbr = None
    measured = measured_task_stages(report)
    for stage in stages:
        values = regs(stage)
        if stage == "init_task":
            need(report["root_follow"]["init_trace"] is True and task_ttbr is None, "unreviewed BSD AST")
            task_ttbr = values["TTBR0_EL1"]
        n, pages, spans = sample(win, stage, values, read(stage + "-translations"),
                                 task_ttbr=task_ttbr, measured=measured)
        chunks += n
        tables.update(pages)
        leaves.update(spans)
    need(sum(kind == "video" for kind, _, _ in leaves) == 2, "incomplete GOP endpoints")
    extra = {}
    if task_ttbr is not None:
        extra["bsd_task"] = dict(ttbr0_at_el1=hex(task_ttbr), user_pages_read=False, el0_observed=False)
        if measured:
            extra["bsd_task"]["verified_el1t_stops"] = len(measured)
    return dict(scope="ArmVirt recorded translation paths only", physical_handoff="HOLD", **extra,
                boot_demonstrated=False, kernel_sha256=sha256, guest_ram_bytes=report["guest_ram_bytes"],
                managed_pa=[hex(win.pa), hex(win.pa + win.span)], vm_roots=[hex(win.top), hex(win.top + PAGE)],
                bootstrap_headroom=win.mapped_end - win.top, snapshots=len(stages), read_chunks=chunks,
                ttbr1_table_pages=len(tables), highest_sampled_table_end=hex(max(tables) + PAGE),
                image_blocks_2m=sum(hi - lo == BLOCK and kind == "image" for kind, lo, hi in leaves),
                dynamic_pages=sum((hi - lo) // PAGE for kind, lo, hi in leaves if kind == "dynamic"),
                gop_samples=2, ramfb_allocation_bytes=ramfb(win, raw("serial.log")),
                gop_page_padding_unobserved=(-win.pixels_end) % PAGE)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    opt = parser.parse_args()
    print(json.dumps(review(opt.folder, opt.kernel, opt.sha256), indent=2))
