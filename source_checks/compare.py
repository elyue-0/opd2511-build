"""Offline XNU cold-object, ordinary-link and optional archived ArmVirt comparison."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from board_entry_memory.check import KERNEL_SHA, need, sealed
from m1.kernel_audit import audit_kernel
from offline.root_contract.prelink import DEVICES, NATIVE
from .compile import WS, APPLE, M1, CI, LOCK, REV, BUILD, CIRUN, HERE, build, digest
from .macho import Image
from .mapping import STAGES, PID_STAGES, GROUPS, archive, controls

TEXT = "__TEXT", "__text"
EXEC = "__TEXT_EXEC", "__text"
POOL = "_bootstrap_pagetables"
FIRST = "_start_first_cpu"
LINKS = {"standalone": KERNEL_SHA, "prelink_input": DEVICES[1],
         "collection": "25abfcdba92c31cc04b493962bdf8ad299609452635fc7670a513b31abe468a2"}
PAIRS = {0x10: "_LowExceptionVectorBase", 0x38: "_excepstack_top", 0x50: "_intstack_top",
         0x68: "_arm_init", 0x94: "__mh_execute_header"}
SYMBOLS = set(PAIRS.values()) | {POOL, FIRST, "__start", "_avail_end", "_PAGE_SHIFT_CONST",
                                "_page_shift_user32", "_ml_parse_cpu_topology", "_arm_vm_init",
                                "_set_mmu_ttb", "_set_mmu_ttb_alternate", "_set_tcr",
                                "_page_size", "_page_mask", "_kernel_stack_size", "_cpu_ttep", *STAGES, *PID_STAGES, "_smsg_bufc",
                                "_unixnu_kernel_stack_shift", "_load_init_program_at_path", "_intstack",
                                "_excepstack", "_stack_addr_mask", "_kernel_stack_mask"}


def words(*values):
    return struct.pack("<"+"I"*len(values), *values)


def word(buf, offset):
    return struct.unpack_from("<I", buf, offset)[0]


def halfwords(value, reg, boot):
    """MOV64 uses four MOVK in reverse order. The compiled C uses MOVZ then MOVK."""
    return words(*((0xf2800000 if boot or i else 0xd2800000) |
                   i << 21 | ((value >> (16*i)) & 0xffff) << 5 | reg
                   for i in ((3, 2, 1, 0) if boot else (0, 1, 2, 3))))


def inspect_object(abi, probe, cold, native):
    shift, size = abi["shift"], abi["page"]
    count, remainder = divmod(abi["pool"], size)
    need(shift == abi["PGSHIFT"] == abi["l3"] == (12 if native else 14) and
         size == abi["PGBYTES"] == 1 << shift and abi["tte_shift"] == 3 and
         abi["entries"] == size >> 3 and abi["l1"]-abi["l2"] == abi["l2"]-shift == shift-3 and
         count == 34 and remainder == 0, "table geometry")
    need((abi["args"], abi["BA_VIRT_BASE"], abi["BA_PHYS_BASE"], abi["BA_MEM_SIZE"],
          abi["BA_TOP_OF_KERNEL_DATA"], abi["BA_BOOT_FLAGS"]) == (1152, 8, 16, 24, 32, 1136),
         "boot_args layout")
    need(abi["link"]-abi["prelink"] == 48 << 20 and abi["link"] % size == 0, "link placement")
    need(abi["stack"] == abi["intstack"] == abi["excepstack"] == 1 << abi["stack_shift"] == 16384,
         "stack sizing")
    tcr = abi["boot_tcr"]
    need((tcr & 63, tcr >> 16 & 63, tcr >> 14 & 3, tcr >> 30 & 3) ==
         ((25, 25, 0, 2) if native else (17, 17, 2, 1)), "TCR granules or address width")
    need(abi["user_tcr"] == (tcr & ~63 | 17 if native else 0), "late TCR")
    key = "__DATA", "__const"
    pool = probe.sections[key]
    need(probe.symbols[POOL] == pool.addr and pool.align == shift and pool.addr % size == 0 and
         pool.size == abi["pool"] and not any(probe.read(key)), "probe pool placement")
    # ORR W0,WZR,#0x000c000c / #0x000e000e and RET. Two packed selector results.
    need(probe.symbols["_selected_shifts"] == 0 and
         probe.read(TEXT) == words(0x320e87e0 if native else 0x320f8be0, 0xd65f03c0),
         "arm_init shift selector")
    code, start = cold.read(TEXT), cold.symbols[FIRST]
    need(cold.symbols["__start"] == 0 and code[:start] ==
         (words(0x14000001) if native else words(0xd503245f, 0x14000001)), "entry branch")
    need(code[cold.symbols["common_start"]:] == halfwords(tcr, 1, True)+words(0xd5182041),
         "TCR write")
    expected = {start+k+4*i: (3+i, name) for k, name in PAIRS.items() for i in (0, 1)}
    expected[start+0x28] = (3, POOL)
    if not native:
        expected[start+0x48] = (2, "_pinst_spsel_1")
    need(cold.text_relocs() == expected, "startup relocation targets")
    clear = (0xd2800002 | count << 5, 0xd377d842) if native else (
        0xd2800002 | abi["entries"] << 5, 0xd37ef442)
    need(code[start+0x78:start+0x94] == words(0xd2800000, 0xaa1903e1, *clear,
                                            0xf8008420, 0xf1000442, 0x54ffffc1), "table clearing")
    guards = []
    if native:
        need(abi["BOOTSTRAP_TABLE_BYTES"] == abi["pool"], "genassym pool limit")
        halt = cold.symbols["common_start"] - 12
        need(code[halt-4:halt+12] == words(0x14000002, 0x14000000, 0xd5033b9f, 0x14000001),
             "failure loop and successful fallthrough")
        for offset in (0x114, 0x1b0):
            pc = start + offset
            need(code[pc-12:pc+4] == words(0x91400442, 0x9140032a | count << 10, 0xeb0a005f,
                                           0x54000002 | ((halt-pc)//4) << 5), "L2 pool guard")
            guards.append(hex(offset))
    report = abi | {k: hex(abi[k]) for k in ("link", "prelink", "boot_tcr", "user_tcr")}
    if not native:
        report["user_tcr"] = None
    return dict(abi=report, inputs=LOCK[native][0], sources_sha256=LOCK[native][1],
                probe_sha256=digest(probe.raw), startup_sha256=digest(cold.raw),
                text_bytes=len(code), relocations=len(expected), cleared_pages=count if native else 4,
                guards_from_first_cpu=guards, pool_pages=count)


def adrp(pc, va, reg):
    diff = (va >> 12) - (pc >> 12)
    need(-(1 << 20) <= diff < (1 << 20), "ADRP range")
    return 0x90000000 | reg | (diff & 3) << 29 | (diff >> 2 & 0x7ffff) << 5


def branch(pc, dest, call=True):
    delta = dest - pc
    need(delta % 4 == 0 and -(1 << 27) <= delta < 1 << 27, "branch range")
    return (0x94000000 if call else 0x14000000) | (delta >> 2 & 0x3ffffff)


def compare_text(cold, link):
    """Compare every word, including words with relocation records and the split trampoline."""
    syms, start, code = link.symbols, cold.symbols[FIRST], cold.read(TEXT)
    first, entry = syms[FIRST], syms["__start"]
    need(start == 4 and word(code, 0) == branch(0, start, False), "object trampoline")
    linked = link.read(EXEC, entry, 4) + link.read(EXEC, first, len(code)-start)
    need(word(linked, 0) == branch(entry, first, False), "linked trampoline")
    relocs = cold.text_relocs()
    for off in range(start, len(code), 4):
        pc = first+off-start
        expected = word(code, off)
        if off in relocs:
            kind, name = relocs[off]
            va, reg = syms[name], expected & 31
            if kind == 3:
                need(expected == 0x90000000 | reg, "unexpected ADRP addend")
                expected = adrp(pc, va, reg)
            else:
                need(kind == 4 and expected == 0x91000000 | reg << 5 | reg,
                     "unexpected ADD or relocation")
                expected |= (va & 0xfff) << 10
        need(word(linked, off) == expected, f"linked startup mismatch at {pc:#x}")
    return dict(bytes=len(linked), relocations=len(relocs), sha256=digest(linked),
                entry=hex(entry), first=hex(first), tcr_pc=hex(first+len(code)-start-4))


def find_call(link, caller, callee, size):
    base = link.symbols[caller]
    text = link.read(EXEC, base, size)
    hits = [base+i for i in range(0, size, 4) if
            word(text, i) == branch(base+i, link.symbols[callee])]
    need(len(hits) == 1, f"expected one call from {caller} to {callee}")
    return hits[0]


def compare_c(abi, link):
    syms = link.symbols
    select = find_call(link, "_arm_init", "_ml_parse_cpu_topology", 0x1000)-24
    shift, alt = syms["_PAGE_SHIFT_CONST"], syms["_page_shift_user32"]
    need(alt % 4 == 0 and link.read(EXEC, select, 24) ==
         words(adrp(select, shift, 21), 0x910002b5 | (shift & 4095) << 10,
               0x52800008 | abi["shift"] << 5, 0xb90002a8,
               adrp(select+16, alt, 9), 0xb9000128 | (alt & 4095) << 8), "linked page shifts")
    call = find_call(link, "_arm_vm_init", "_set_tcr", 0x2000)
    for back, name in ((40, "_set_mmu_ttb_alternate"), (20, "_set_mmu_ttb")):
        need(link.read(EXEC, call-back, 4) == words(branch(call-back, syms[name])), "TTBR call order")
    need(link.read(EXEC, call-16, 16) == halfwords(abi["user_tcr"], 0, False) and
         link.read(EXEC, call+4, 12) == words(0xd508831f, 0xd5033b9f, 0xd5033fdf),
         "arm_vm_init TCR switch and invalidation")
    return dict(selector=hex(select), set_tcr_call=hex(call), shift=abi["shift"],
                user32_shift=abi["shift"], boot_tcr=hex(abi["boot_tcr"]), vm_tcr=hex(abi["user_tcr"]))


def compare_link(abi, cold, kind):
    path = WS/"m1-work/stock"/DEVICES[0]/NATIVE if kind == "prelink_input" else CI/("mach.opd2511."+kind)
    link = Image(sealed(path, LINKS[kind]), SYMBOLS)
    audit = audit_kernel(path, require_standalone=kind == "standalone")
    key = "__DATA_CONST", "__const"
    pool = link.symbols[POOL]
    next_symbol = min(x for x in link.defined if x > pool)
    need(link.symbols["__mh_execute_header"] == abi["link"] and
         link.sections["__PRELINK_TEXT", "__text"].addr == abi["prelink"] and
         link.sections[key].align == abi["shift"] and pool % abi["page"] == 0 and
         next_symbol == pool+abi["pool"] == link.symbols["_avail_end"] and
         not any(link.read(key, pool, abi["pool"])), "linked layout or pool bounds")
    need(int.from_bytes(link.read(key, link.symbols["_unixnu_kernel_stack_shift"], 4), "little") ==
         abi["stack_shift"] and all(link.symbols["_"+name+"_top"]-link.symbols["_"+name] == abi[name]
                                   for name in ("intstack", "excepstack")), "linked stack geometry")
    for anchor, section in (("__start", EXEC), ("_cpu_ttep", key), ("_smsg_bufc", ("__DATA", "__common"))):
        span = link.sections[section]
        need(all(span.addr <= link.symbols[k] < span.addr+span.size for k in (anchor, *GROUPS[anchor])),
             "projection crosses a section")
    text = compare_text(cold, link)
    need(audit["sha256"] == LINKS[kind] and text["tcr_pc"] == audit["tcr_write_va"] and
         audit["boot_tcr"] == hex(abi["boot_tcr"]), "link identity or TCR")
    return dict(sha256=LINKS[kind], standalone_fixups=audit["standalone_fixups"],
                cold=text, c=compare_c(abi, link), pool=[hex(pool), hex(next_symbol)]), link.symbols


def review(capture=None, pid1_capture=None):
    result = dict(status="ORDINARY_COLD_SLICES_MATCH", apple_rev=REV, native_recipe_sha256=BUILD,
                  native_run_sha256=CIRUN, probe_source_sha256=digest((HERE/"probe.c").read_bytes()),
                  compiler=subprocess.check_output(["/usr/bin/clang-22", "--version"], text=True).splitlines()[0],
                  full_kernel_rebuild=False, pid1_proven=False, physical_handoff="HOLD")
    for native, src in ((False, APPLE), (True, M1)):
        with TemporaryDirectory(prefix="cold-abi-") as scratch:
            abi, probe, cold = build(src, Path(scratch), native)
            result["native" if native else "apple"] = inspect_object(abi, probe, cold, native)
    standalone, syms = compare_link(abi, cold, "standalone")
    collection, other = compare_link(abi, cold, "collection")
    need(syms == other and all(standalone[k] == collection[k] for k in ("cold", "c", "pool")),
         "historical link divergence")
    result.update(standalone=standalone, collection=collection, bounds=controls(abi))
    if capture is not None:
        result["armvirt"] = archive(capture, abi, syms, int(standalone["cold"]["tcr_pc"], 16))
    if pid1_capture is not None:
        prelink, original = compare_link(abi, cold, "prelink_input")
        need(syms == original and all(standalone[k] == prelink[k] for k in ("cold", "c", "pool")),
             "prelink input startup divergence")
        result["prelink_input"] = prelink
        result["pid1_armvirt"] = archive(pid1_capture, abi, original, int(prelink["cold"]["tcr_pc"], 16),
                                          fileset=True)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--capture", type=Path, help="pinned ordinary ArmVirt test-gsws3hdj directory")
    cli.add_argument("--pid1-capture", type=Path, help="pinned APFS ArmVirt test-6_b7wuta directory")
    print(json.dumps(review(**vars(cli.parse_args())), sort_keys=True, indent=2))
