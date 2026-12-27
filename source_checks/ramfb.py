"""Pure ArmVirt comparison of retained scanout, stage-1 translations and console publication."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

from . import ramfb_guest as cfg
from .compile import M1
from .compare import EXEC, find_call
from .ramfb_guest import (FB, PA, PLANE, ARGS, LINK, SETUP, LIMIT, COMMAND, HERE,
                          KERNEL_SHA, RECEIPT, prepare, assemble, budget, guest, need, sealed, digest)

PAGE = 4096
TILE = 252*3200+352*4
COVER = (PLANE+PAGE-1) & -PAGE
PPM = b"P6\n800 600\n255\n"
FRAME = "fbc5bc64cb5488c4cdb8bd26d5e2ea16356e4097e2db3a2a3a9b02786ce2b472"
FB_BITS = 0x6000000000040f
BOOT, LATE = 0x80022a5192519, 0x80022a5192511
ROOT, TOP = 0x8861b7000, 0x887a28000
SOURCES = {
    "osfmk/arm64/start.s": "5cb1e85de4a7eede67a95141fff018917522b389ef223e5cee8b1084ec757032",
    "osfmk/arm/io_map.c": "bbc7fd5a0bb6dd26507854801f1f8bdb3e65012a7846dc4c31a09dc48d7f942e",
    "osfmk/arm/pmap/pmap.c": "33dab402ad052edcfa5647b8c8c3401b875306048f0c93f250757eec6d3c2c39",
    "osfmk/console/video_console.c": "e6196daa2cb7d9c7ae080f3a75e70f5f63da5e9cea11f7d32bf3f24efb08cea5",
    "pexpert/arm/pe_init.c": "adfdf3ede1b51363404f8aa801a59fe1e50066ab2f14b427c58e2e15eeb6a7ec",
}


def raster(raw, ppm):
    need(len(raw) == PLANE and ppm.startswith(PPM) and len(ppm) == len(PPM)+800*600*3,
         "800x600 scanout extent")
    need(all(raw[2-i::4] == ppm[len(PPM)+i::3] for i in range(3)), "ramfb RGB mismatch")


def old_screen(archive):
    r = json.loads(sealed(archive/"result.json", RECEIPT))
    def read(name):
        return sealed(archive/name, r["files"][name])
    for name in ("pre-EBS", "entry", "arm_vm_init", "_gc_enable", "stop"):
        raw = read(name+".bgrx")
        raster(raw, read(name+".ppm"))
        need((digest(raw) == FRAME) == (name != "stop"), "archived frame transition")
    saved = json.loads(read("_panic-translations.json"))
    vinfo = bytes.fromhex(saved["reads"]["vc._vinfo"]["raw"])
    va, = struct.unpack_from("<Q", vinfo, 16)
    need(struct.unpack_from("<4I", vinfo) == (600, 800, 32, 3200) and
         struct.unpack_from("<Q", vinfo, 64)[0] == FB, "archived console geometry")
    need(va % PAGE == 0, "archived VA alignment")
    for key, offset in (("vc.first", 0), ("vc.last", PLANE-32)):
        record = saved["reads"][key]
        page, = record["pages"]
        need(int(page["va"], 16) == va+offset and int(page["pa"], 16) == FB+offset and
             bytes.fromhex(record["raw"]) == raw[offset:offset+32], "archived pixel endpoints")
        table = int(saved["root"], 16)
        for shift, (slot, entry) in zip((30, 21, 12), page["path"], strict=True):
            desc = int(entry, 16)
            need(int(slot, 16) == table + (((va+offset) >> shift) & 511)*8 and desc & 3 == 3,
                 "archived endpoint path")
            table = desc & 0xfffffffff000
        need(table+(offset % PAGE) == FB+offset and desc == table | FB_BITS, "archived leaf")
    return dict(panic_va=hex(va), endpoint_paths=2, retained_sha256=FRAME, final_sha256=digest(raw))


def compare_archived_regs(archive, rows):
    files = json.loads(sealed(archive/"result.json", RECEIPT))["files"]
    names = {"entry": "entry", "before_tcr": "before_tcr", "after_tcr": "after_tcr",
             "arm_init": "arm_init_target", "arm_vm_init": "arm_vm_init", "vm_return": "vm_return",
             "create_console": "_PE_create_console", "initialize_screen": "_initialize_screen",
             "gc_enable": "_gc_enable"}
    for name, old in names.items():
        filename = old+".json"
        saved = json.loads(sealed(archive/filename, files[filename]))
        row = rows[name]
        keys = ["pc", "ESR_EL1"]
        if name == "entry":
            # Reset and UEFI have different inherited SCTLR, TCR, TTBR0 and VBAR.
            keys.append("x0")
        elif name == "before_tcr":
            keys.extend(("sp", "VBAR", "x1", "x25"))
        elif name == "after_tcr":
            keys.extend(("VBAR", "TCR_EL1"))
        else:
            keys.extend(("VBAR", "SCTLR", "TCR_EL1", "TTBR0_EL1", "TTBR1_EL1"))
        need(all(row[k] == saved[k] for k in keys) and
             (int(row["cpsr"], 16) ^ int(saved["cpsr"], 16)) & 0x3cf == 0, "archive state "+name)


def scan_tables(read, root0, root1, va, expected, *, panel=False):
    """Walk every reachable TTBR1 table, and the bootstrap TTBR0 or the late empty root."""
    base, end, top = ((cfg.PANEL_BASE, cfg.PANEL_END, cfg.PANEL_TOP) if panel
                      else (FB, FB+COVER, TOP))
    size = cfg.PANEL_SIZE if panel else COVER
    need(type(expected) is int and 0 <= expected <= size//PAGE, "framebuffer extent")
    counts, aliases = Counter(), {}
    def walk(table, prefix, level):
        need(sum(counts.values()) < 256 and PA <= table < PA+(256 << 20) and table % PAGE == 0,
             "out-of-window translation table")
        counts[level] += 1
        shift = (30, 21, 12)[level]
        for index, (desc,) in enumerate(struct.iter_unpack("<Q", read(table))):
            if not desc & 1:
                continue
            pa = desc & 0xfffffffff000
            address = prefix | index << shift
            if level < 2 and desc & 2:
                walk(pa, address, level+1)
                continue
            need(pa % (1 << shift) == 0 and (level != 2 or desc & 2), "invalid leaf")
            if pa < end and pa+(1 << shift) > base:
                need(level == 2 and desc == pa | FB_BITS and address not in aliases,
                     "unexpected framebuffer alias or attributes")
                aliases[address] = pa
    need(root0 in (ROOT, top) and root1 in (ROOT+PAGE, top+PAGE), "unexpected root")
    if root0 == top:
        need(not any(read(root0)), "expected empty initial TTBR0")
    else:
        walk(root0, 0, 0)
    walk(root1, 0xffffff8000000000, 0)
    need(aliases == {va+i*PAGE: base+i*PAGE for i in range(expected)}, "framebuffer coverage")
    return dict(tables=[counts[k] for k in range(3)], mapped_pages=len(aliases))


class Trace:
    """Record and replay only selected registers, bounded data and page-table observations."""
    def __init__(self, folder, recorded=None, *, live=None, panel=False):
        self.panel = panel
        self.folder, self.live = folder, live
        self.saved = {} if recorded is None else recorded
        self.rows = {}

    def get(self, key, capture):
        need(key not in self.row, "duplicate sample")
        value = capture() if self.live else self.saved[self.name][key]
        self.row[key] = value
        return value

    def stop(self, name, pc, *, step=False, watch=None):
        need(name not in self.rows, "duplicate stage")
        self.name, self.row = name, {}
        self.rows[name] = self.row
        if self.live:
            _, q, g = self.live
            if step:
                g.step()
            elif watch is None:
                g.until(pc)
            else:
                target = f"2,{watch:x},4"
                need(g.request("Z"+target) == "OK", "watchpoint activation")
                self.get("watch", lambda: g.request("c"))
                need(g.request("z"+target) == "OK", "watchpoint removal")
            need(not q.call("query-status")["running"], "guest still running")
        if watch is not None:
            if not self.live:
                self.get("watch", None)
            need(re.fullmatch(r"T05(?:thread:[^;]+;)?watch:"+hex(watch)[2:]+r";", self.row["watch"]),
                 "wrong pixel watchpoint")
        need(self.reg("pc") == pc and self.reg("ESR_EL1") == 0 and self.reg("cpsr") & 12 == 4,
             "EL1 stop "+name)

    def reg(self, key):
        return int(self.get(key, lambda: hex(self.live[2].read(key))), 16)

    def memory(self, va, n):
        def read():
            try:
                return self.live[2].memory(va, n).hex()
            except ValueError as exc:
                if str(exc) == f"gdb 'm{va:x},{n:x}': E14":
                    return "E14"
                raise
        value = self.get(f"rsp.{va:x}.{n}", read)
        if value == "E14":
            return None
        need(len(value) == n*2, "short RSP read")
        return bytes.fromhex(value)

    def u64(self, va):
        return struct.unpack("<Q", self.memory(va, 8))[0]

    def blob(self, addr, size):
        screen = addr is None
        fb, plane, display = ((cfg.PANEL_BASE, cfg.PANEL_SIZE, len(b"P6\n3392 2400\n255\n")+cfg.PANEL_SIZE*3//4)
                              if self.panel else (FB, PLANE, len(PPM)+800*600*3))
        need((screen and size == display) or
             (addr == fb and size == plane) or
             (addr == ROOT and size == 34*PAGE) or
             (not screen and PA <= addr < PA+(256 << 20) and addr % PAGE == 0 and size == PAGE),
             "out-of-scope physical observation")
        key = "display" if screen else f"ram.{addr:x}.{size}"
        if self.live:
            w, q, _ = self.live
            p = w/("scan.ppm" if screen else "sample")
            if screen:
                q.call("screendump", filename=str(p))
            else:
                q.call("pmemsave", val=addr, size=size, filename=str(p))
            raw = p.read_bytes()
            h = self.get(key, lambda: digest(raw))
            out = self.folder/(h+".z")
            if not out.exists():
                out.write_bytes(zlib.compress(raw))
        else:
            h = self.get(key, None)
            need(re.fullmatch("[0-9a-f]{64}", h), "observation digest")
            dec = zlib.decompressobj()
            raw = dec.decompress((self.folder/(h+".z")).read_bytes(), size+1)
            need(dec.eof and not dec.unused_data and digest(raw) == h, "observation integrity")
        need(len(raw) == size, "observation length")
        return raw

    def screen(self):
        raw = self.blob(FB, PLANE)
        raster(raw, self.blob(None, len(PPM)+800*600*3))
        return raw


def observe(trace, link, archive):
    syms = link.symbols
    for name, h in SOURCES.items():
        sealed(M1/name, h)
    sealed(HERE/"ramfb.S", "a3835ec7ee848ac2955ae462c20a1af2d5db3350bc6e4cda916f6fe5f243983a")
    historical = old_screen(archive)
    tcr = syms["_start_first_cpu"] + 0x24c
    screen = syms["_initialize_screen"]
    pmap = syms["_pmap_map_bd_with_options"]
    mapping = find_call(link, "_initialize_screen", "_ml_io_map_unmappable", 0x400)
    vm_return = find_call(link, "_arm_init", "_arm_vm_init", 0x1000)+4
    points = {}
    green = bytes.fromhex("00ff0000")*8

    def stop(name, va, *, cold=False, step=False, mmu=True, late=False, code=None, watch=None,
             transition=None):
        pc = va+PA-LINK if cold else va
        trace.stop(name, pc, step=step, watch=watch)
        expected = link.read(EXEC, va, 4)
        need(trace.memory(pc, 4) == expected and
             (code is None or expected == struct.pack("<I", code)), "instruction at "+name)
        state, root0, root1, vectors, control = (trace.reg(k) for k in
            ("SCTLR", "TTBR0_EL1", "TTBR1_EL1", "VBAR", "TCR_EL1"))
        need(state & 0x1005 == (0x1005 if mmu else 0), "SCTLR at "+name)
        if cold and not mmu:
            need(int(trace.row["cpsr"], 16) & 0x3c0 == 0x3c0,
                 "unmasked cold exception")
        if mmu:
            top = TOP if late else ROOT
            roots = transition or (top, top+PAGE, LATE if late else BOOT)
            need((root0, root1, control) == roots and vectors == syms["_ExceptionVectorsBase"],
                 "translation regime at "+name)
        # This read uses QEMU's debugger translation. No load is inserted into XNU.
        need(trace.memory(FB+TILE, 32) == (None if mmu else green), "raw VA probe at "+name)
        points[name] = dict(pc=hex(pc), mmu=mmu)
        return root0, root1, vectors, control

    def retained():
        need(digest(trace.screen()) == FRAME, "retained pixels at "+trace.name)

    def scan(va=0, count=0):
        cache = {}
        def read(addr):
            if addr not in cache:
                cache[addr] = trace.blob(addr, PAGE)
            return cache[addr]
        roots = [int(trace.row[key], 16) for key in ("TTBR0_EL1", "TTBR1_EL1")]
        points[trace.name].update(scan_tables(read, *roots, va, count))

    def early(name, va, opcode, *, step=False):
        return stop(name, va, cold=True, step=step, mmu=False, code=opcode)

    stop("entry", syms["__start"], cold=True, mmu=False)
    need(trace.reg("x0") == ARGS, "direct boot arguments")
    retained()
    low = syms["_LowExceptionVectorBase"]+PA-LINK
    high = syms["_ExceptionVectorsBase"]
    need(early("before_tcr", tcr, 0xd5182041) == (0, 0, low, 0), "direct pre-TCR context")
    need(trace.reg("x1") == BOOT and trace.reg("x25") == ROOT and
         trace.reg("sp") == syms["_intstack_top"], "bootstrap root or deferred stack")
    old = json.loads(sealed(archive/"result.json", RECEIPT))["files"]["bootstrap.bin"]
    need(trace.blob(ROOT, 34*PAGE) == sealed(archive/"bootstrap.bin", old), "bootstrap pool mismatch")
    retained()
    need(early("after_tcr", tcr+4, 0x927fbb20, step=True) == (0, 0, low, BOOT), "TCR write")
    setter = syms["_set_mmu_ttb"]+4
    need(early("before_ttbr0", setter, 0xd5182000) == (0, 0, low, BOOT), "pre-TTBR0")
    need(early("after_ttbr0", setter+4, 0xd5033fdf, step=True) == (ROOT, 0, low, BOOT), "TTBR0")
    need(early("before_ttbr1", tcr+0x1c, 0xd5182020) == (ROOT, 0, low, BOOT), "pre-TTBR1")
    both = ROOT, ROOT+PAGE, low, BOOT
    need(early("after_ttbr1", tcr+0x20, 0xaa1f03e0, step=True) == both, "TTBR1")
    need(early("before_vbar", tcr+0xa0, 0xd518c000) == both, "pre-VBAR")
    need(trace.reg("x0") == high, "high VBAR target")
    gap = ROOT, ROOT+PAGE, high, BOOT
    need(early("after_vbar", tcr+0xa4, 0xb0003be0, step=True) == gap, "VBAR")
    need(early("before_sctlr", tcr+0x170, 0xd5181000) == gap, "high VBAR gap")
    need(trace.reg("x0") == 0xfc54793d, "SCTLR operand")
    retained()
    stop("before_isb", tcr+0x174, cold=True, step=True, code=0xd5033fdf)
    scan()
    stop("after_isb", tcr+0x178, cold=True, step=True, code=0xf2e00001)
    scan()
    retained()
    stop("before_return", tcr+0x1a8, cold=True, code=0xd65f03c0)
    kva_args = LINK+ARGS-PA
    need(trace.reg("x0") == kva_args and trace.reg("x30") == syms["_arm_init"], "cold RET")
    stop("arm_init", syms["_arm_init"], step=True)
    need(trace.reg("x0") == kva_args and trace.u64(kva_args+0x28) == FB and
         trace.reg("sp") == syms["_intstack_top"], "video PA in boot_args or initial stack")
    scan()
    retained()
    stop("arm_vm_init", syms["_arm_vm_init"])
    scan()
    retained()
    alternate = syms["_set_mmu_ttb_alternate"]+4
    stop("before_vm_ttbr1", alternate, code=0xd5182020)
    need(trace.reg("x0") == TOP+PAGE, "VM TTBR1 operand")
    mixed = ROOT, TOP+PAGE, BOOT
    stop("vm_ttbr1", alternate+4, step=True, transition=mixed, code=0xd5033fdf)
    scan()
    stop("before_vm_ttbr0", setter, transition=mixed, code=0xd5182000)
    need(trace.reg("x0") == TOP, "VM TTBR0 operand")
    roots = TOP, TOP+PAGE, BOOT
    stop("vm_ttbr0", setter+4, step=True, transition=roots, code=0xd5033fdf)
    scan()
    stop("before_vm_tcr", syms["_set_tcr"], transition=roots, code=0xd5182040)
    need(trace.reg("x0") == LATE, "VM TCR operand")
    stop("vm_tcr", syms["_set_tcr"]+4, late=True, step=True, code=0xd5033fdf)
    scan()
    for name, pc in (("vm_return", vm_return), ("create_console", syms["_PE_create_console"]),
                     ("initialize_screen", screen), ("call_map", mapping)):
        stop(name, pc, late=True)
        need(trace.u64(syms["_vinfo"]+16) == 0 and trace.u64(syms["_kernel_map"]) == 0,
             "unexpected existing console mapping")
        scan()
    need((trace.reg("x0"), trace.reg("x1"), trace.reg("x2")) == (FB, COVER, 7), "map args")
    va = trace.u64(syms["_virtual_space_start"])
    need(va >= 0xffffff8000000000 and va % PAGE == 0 and va+COVER < 1 << 64,
         "dynamic map VA")
    need(trace.memory(va, 4) is None, "premature alias")
    retained()
    stop("map_bd", pmap, late=True)
    need((trace.reg("x0"), trace.reg("x1"), trace.reg("x2"), trace.reg("x3"), trace.reg("x4")) ==
         (va, FB, FB+COVER, 3, 0) and trace.u64(syms["_virtual_space_start"]) == va+COVER,
         "early mapping reservation")
    stop("first_store", pmap+0x1bc, late=True, code=0xf9000019)
    slot = trace.reg("x0")
    need(trace.reg("x25") == FB | FB_BITS and trace.u64(slot) == 0, "first descriptor operand")
    scan()
    stop("one_page", pmap+0x1c0, late=True, code=0xd5033a9f, step=True)
    need(trace.u64(slot) == FB | FB_BITS, "first table store")
    scan(va, 1)
    pages = COVER//PAGE
    stop("before_tlbi", pmap+0x32c, late=True, code=0xd508831f)
    scan(va, pages)
    stop("after_tlbi", pmap+0x330, late=True, step=True, code=0x14000008)
    stop("before_sync", pmap+0x350, late=True, code=0xd5033b9f)
    scan(va, pages)
    stop("sync_isb", pmap+0x354, late=True, step=True, code=0xd5033fdf)
    stop("after_sync", pmap+0x358, late=True, step=True, code=0xaa1603e0)
    scan(va, pages)
    stop("map_return", mapping+4, late=True, code=0xaa0003f4)
    need(trace.reg("x0") == va and trace.u64(syms["_vinfo"]+16) == 0, "mapping return")
    scan(va, pages)
    need(trace.memory(va+TILE, 32) == green, "map-return RSP pixel")
    retained()
    stop("publish", screen+0x270, late=True, code=0xf9000b3c)
    need(trace.reg("x28") == va and trace.reg("x25") == syms["_vinfo"] and
         trace.u64(syms["_vinfo"]+16) == 0, "pending console address")
    stop("published", screen+0x274, late=True, step=True)
    need(trace.u64(syms["_vinfo"]+16) == va, "published virtual address")
    stop("gc_enable", syms["_gc_enable"], late=True)
    need(trace.u64(syms["_vinfo"]+16) == va and trace.u64(syms["_vinfo"]+64) == FB and
         trace.memory(syms["_vinfo"], 16) == struct.pack("<4I", 600, 800, 32, 3200),
         "live console information")
    scan(va, pages)
    retained()
    store = syms["_gc_enable"]+0x3a4
    stop("pixel_watch", store, late=True, watch=va+TILE, code=0xad3f8220)
    need(trace.reg("x17")-16 == va+TILE and trace.memory(va+TILE, 32) == green, "STP destination")
    before = trace.screen()
    stop("pixel_after", store+4, late=True, step=True)
    after = trace.screen()
    need(trace.memory(va+TILE, 32) == bytes(32) and before[TILE:TILE+32] == green and
         after == before[:TILE]+bytes(32)+before[TILE+32:], "single-step pixel delta")
    compare_archived_regs(archive, trace.rows)
    return dict(status="ARMVIRT_ORDINARY_RAMFB_TIMELINE", direct_no_efi=True,
                archived=historical, frame_pa=hex(FB), mapped_va=hex(va), mapped_pages=pages,
                visible_bytes=PLANE, mapped_bytes=COVER, stage_count=len(points), stages=points,
                marker=dict(x=352, y=252, before=green[:4].hex(), after="00000000", pixels=8),
                boot_demonstrated=False, physical_handoff="HOLD")


def write(path, data):
    with path.open("x") as stream:
        json.dump(data, stream, sort_keys=True, indent=2)
        stream.write("\n")


def capture(folder, archive):
    budget()
    folder.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="ramfb-") as d:
        work = Path(d)
        helper = assemble(work)
        link, payload = prepare(archive, work)
        with guest(work, folder) as (q, g):
            trace = Trace(folder, live=(work, q, g))
            result = observe(trace, link, archive)
    write(folder/"trace.json", trace.rows)
    result.update(ordinary_sha256=KERNEL_SHA, payload_sha256=payload, setup_sha256=helper,
                  receipt_sha256=RECEIPT, trace_sha256=digest((folder/"trace.json").read_bytes()),
                  qemu=subprocess.check_output([COMMAND[0], "--version"], text=True).splitlines()[0],
                  command=COMMAND, budget=budget())
    write(folder/"result.json", result)
    return result


def replay(folder, archive, expected):
    result = json.loads(sealed(folder/"result.json", expected))
    trace = Trace(folder, json.loads(sealed(folder/"trace.json", result["trace_sha256"])))
    link, payload = prepare(archive)
    summary = observe(trace, link, archive)
    need(trace.rows == trace.saved and all(result[k] == v for k, v in summary.items()),
         "observation drift")
    resources = result["budget"]
    need(0 < resources["peak"] <= resources["limit"] == LIMIT and not resources["swap"] and
         not any(resources["events"][k] for k in ("max", "oom", "oom_kill")), "capture limits")
    need((result["command"], result["payload_sha256"], result["ordinary_sha256"],
          result["setup_sha256"], result["receipt_sha256"]) ==
         (COMMAND, payload, KERNEL_SHA, SETUP, RECEIPT), "capture identity")
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--archive", type=Path, default=HERE.parent/"chain/test-gsws3hdj")
    op = cli.add_mutually_exclusive_group(required=True)
    op.add_argument("--capture", action="store_true")
    op.add_argument("--replay", metavar="RESULT_SHA256")
    opt = cli.parse_args()
    if opt.capture:
        capture(opt.folder, opt.archive)
    sha = opt.replay or digest((opt.folder/"result.json").read_bytes())
    out = replay(opt.folder, opt.archive, sha)
    print(out["status"], out["stage_count"], "stops", out["mapped_va"], out["mapped_pages"], "pages", sha)
