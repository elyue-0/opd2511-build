#!/usr/bin/env python3
"""Offline comparison of the selected KC's stack layout with saved QEMU observations.

Run from this checkout with Python 3.11 or newer and -B. No guest is started.
The optional original KC identifies the original import target by public Mach-O
metadata. Without --evidence all numbers are file values, not runtime state.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from check_candidate import KERNEL, LINK, chains
from check_security_kc import KC_SHA, MASK, ROOTS, Mach, check

CANDIDATE_SHA = "ec1a3118877397d6ec2f3c231af05ee497a3517ff00e3ebbc85ad409bcd2cb37"
PAGE = 4096
RAM = 0x40000000
KERNEL_PA = {1 << 30: 0x48004000, 4 << 30: 0x108004000, 34 << 30: 0x886004000}
EXTRA_STAGE = "_img4_interface_register"
PA_MASK = (1 << 48) - 1
# osfmk/kern/stack.c, mach/arm/vm_param.h, arm/arm_init.c and vm/vm_resident.c.
FIELDS = {"_unixnu_kernel_stack_shift": 4, "_PAGE_SHIFT_CONST": 4,
          "_kernel_stack_size": 8, "_kernel_stack_mask": 8,
          "_stack_addr_mask": 8, "_vm_kernel_slide": 8}
OPTIONAL = {"_page_size": 8, "_page_mask": 8, "amfi_stack_slot": 8}
STAGES = ("_kernel_bootstrap_thread", "_InitIOKit", "_panic")
ATTACH, LOAD = "_machine_stack_attach", "_load_context"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def named(m, needed):
    off, count, strings, size = struct.unpack_from("<4I", m.data, m.commands[2])
    check(off+16*count <= len(m.data) and strings+size <= len(m.data), "symbol table bounds")
    wanted = {n.encode() for n in needed}
    found = {}
    for idx, typ, sec, _, va in struct.iter_unpack("<IBBHQ", memoryview(m.data)[off:off+16*count]):
        if typ & 0xe0 or typ & 0xe != 0xe:
            continue
        check(idx < size, "invalid symbol string index")
        pos = strings+idx
        name = m.data[pos:m.data.index(0,pos,strings+size)]
        if name not in wanted:
            continue
        text = name.decode()
        check(text not in found and 1 <= sec <= len(m.sections), "ambiguous symbol "+text)
        found[text] = va
    check(set(found) == set(needed), "missing XNU symbols "+str(sorted(set(needed)-found.keys())))
    return found


def page_import(amfi):
    """Resolve the import using S_NON_LAZY_SYMBOL_POINTERS and LC_DYSYMTAB."""
    d = amfi.data
    syms, count, strings, length = struct.unpack_from("<4I", d, amfi.commands[2])
    indirect, total = struct.unpack_from("<II", d, amfi.commands[11]+48)
    cursor = amfi.base+32
    matches = []
    for _ in range(struct.unpack_from("<I",d,amfi.base+16)[0]):
        cmd, n = struct.unpack_from("<II", d, cursor)
        if cmd == 25:
            for pos in range(cursor+72,cursor+n,80):
                sec, seg, addr, size = struct.unpack_from("<16s16sQQ", d, pos)
                if (seg.rstrip(b"\0"), sec.rstrip(b"\0")) != (b"__DATA_CONST", b"__got"):
                    continue
                flags, start = struct.unpack_from("<II", d, pos+64)
                check(flags & 255 == 6 and size%8 == 0 and start+size//8 <= total,
                      "unexpected pointer section or indirect symbol bounds")
                for i in range(size//8):
                    idx, = struct.unpack_from("<I", d, indirect+4*(start+i))
                    if idx & 0xc0000000:  # local or absolute
                        continue
                    check(idx < count, "bad indirect symbol index")
                    offset, typ = struct.unpack_from("<IB", d, syms+16*idx)
                    check(offset < length, "bad indirect name")
                    name = d[strings+offset:d.index(0,strings+offset,strings+length)]
                    if name == b"_PAGE_SHIFT_CONST":
                        check(typ == 1, "unexpected reference type")
                        matches.append(addr+8*i)
        cursor += n
    check(len(matches) == 1, "expected a single declared page-shift import")
    return matches[0]


def image(path, expected, original=False):
    data = path.read_bytes()
    check(digest(data) == expected, "image SHA-256 mismatch")
    kc = Mach(data,0,12)
    kernel = Mach(data,kc.files[KERNEL][1],2)
    amfi = Mach(data,kc.files[ROOTS[1]][1],11)
    base = kc.segments["__TEXT"][0]
    slot = page_import(amfi)
    target = "_PAGE_SHIFT_CONST" if original else "_unixnu_kernel_stack_shift"
    required = {"_PAGE_SHIFT_CONST"} if original else (
        set(FIELDS) | set(OPTIONAL)-{"amfi_stack_slot"} | set(STAGES) | {ATTACH, LOAD, "_cpu_ttep", EXTRA_STAGE})
    symbols = named(kernel, required)
    refs = [(dest, auth) for src,dest,auth,_ in chains(kc,8,{}) if src == slot]
    check(refs == [(symbols[target],0)], "unexpected slot or file target")
    initial = {}
    for name,width in ({"_PAGE_SHIFT_CONST":4} if original else FIELDS).items():
        va = symbols[name]
        start, _, off, length = kernel.segments["__DATA_CONST"]
        check(start <= va <= start+length-width and va%width == 0, "invalid global "+name)
        initial[name] = int.from_bytes(data[off+va-start:off+va-start+width],"little")
    symbols["amfi_stack_slot"] = slot
    if not original:
        check(base == LINK and initial["_unixnu_kernel_stack_shift"] == 14, "unexpected linked configuration")
    report = dict(sha256=expected, kernel_uuid=str(kernel.uuid), member_uuid=str(amfi.uuid),
                  import_name="_PAGE_SHIFT_CONST", linked_target=target, slot_offset=hex(slot-base),
                  initial_globals=initial, arch=kernel.description["arch"],
                  member_code_signature_command=amfi.description["LC_CODE_SIGNATURE"])
    return report, symbols, data


def replay_read(snapshot, key, va, width, descriptors, ram_end):
    """Recompute each descriptor address from TTBR1. Reuse no guest code."""
    record = snapshot["reads"][key]
    raw = bytes.fromhex(record["raw"])
    check(len(raw) == width and digest(raw) == record["sha256"], "read content drift "+key)
    # Each field, PC and pointer in this ABI is naturally aligned and contained in one page.
    check(va % width == 0 and len(record["pages"]) == 1 and va >= 0xffffff8000000000, "field extent "+key)
    part = record["pages"][0]
    check(int(part["va"],16) == va and part["size"] == width, "wrong read address "+key)
    table = int(snapshot["root"],16)
    path = iter(part["path"])
    for shift in (30,21,12):
        pair = next(path,None)
        check(pair is not None, "short translation path "+key)
        addr, desc = (int(value,16) for value in pair)
        expected = table+8*((va>>shift)&511)
        check(addr == expected and RAM <= addr <= ram_end-8 and 0 <= desc <= MASK
              and descriptors.setdefault(addr,desc) == desc and desc&1, "descriptor drift "+key)
        if shift == 12 or desc&3 == 1:
            check(shift != 12 or desc&3 == 3, "invalid L3 descriptor")
            mask = (1<<shift)-1
            pa = (desc & PA_MASK & ~mask) | (va & mask)
            check(RAM <= pa <= ram_end-width and pa == int(part["pa"],16) and next(path,None) is None,
                  "wrong physical address "+key)
            return int.from_bytes(raw,"little")
        table = desc & PA_MASK & -PAGE
    raise ValueError("missing leaf descriptor")


def frame(read, stage, symbols, data, ram_end, required=True):
    regs = {k:int(v,16) for k,v in read(stage).items()}
    snap = read(stage+"-translations")
    tcr = regs["TCR_EL1"]
    root = regs["TTBR1_EL1"] & PA_MASK & -PAGE
    check(root == int(snap["root"],16) and (tcr>>30 & 3,tcr>>16 & 63,tcr>>59 & 1) == (2,25,0)
          and regs["SCTLR"] & 0x1005 == 0x1005, "unsupported stage translation "+stage)
    desc = {}
    pc = regs["pc"]
    name = ATTACH if stage.startswith(ATTACH) else stage
    check(pc == symbols[name] and regs["sp"]%16 == 0, "wrong stage or unaligned SP "+stage)
    check(replay_read(snap,"pc",pc,4,desc,ram_end) == struct.unpack_from("<I",data,pc-LINK)[0],
          "XNU instruction drift "+stage)
    check(replay_read(snap,"_cpu_ttep",symbols["_cpu_ttep"],8,desc,ram_end) == root,"TTBR1 mismatch")
    fields = {}
    for key,width in (FIELDS | OPTIONAL).items():
        label = "abi."+key
        if label not in snap["reads"]:
            check(not required or key not in FIELDS, "uncaptured ABI field "+stage+" "+label)
            continue
        fields[key] = replay_read(snap,label,symbols[key],width,desc,ram_end)
    return regs,fields


def geometry(values, command, symbols):
    check("kernel_stack_pages" not in command, "only default XNU stack configuration is covered")
    size = values["_kernel_stack_size"]
    shift = values["_unixnu_kernel_stack_shift"]
    # vm_param.h defaults to four 4K units for this build. stack.c first rounds
    # the requested stack size up to a power of two to obtain its address mask.
    check(size == 4*4096 and shift == (size-1).bit_length(), "unexpected default stack size or shift")
    alignment = 1 << shift
    check(values["_stack_addr_mask"] == alignment-1 and values["_kernel_stack_mask"] == (-alignment & MASK),
          "stack size, shift and masks disagree")
    check(values["_PAGE_SHIFT_CONST"] == 12 and values["_vm_kernel_slide"] == 0, "page shift or slide drift")
    if "_page_size" in values:
        check(values["_page_size"] == PAGE, "VM page size drift")
    if "_page_mask" in values:
        check(values["_page_mask"] == PAGE-1, "VM page mask drift")
    if "amfi_stack_slot" in values:
        check(values["amfi_stack_slot"] == symbols["_unixnu_kernel_stack_shift"],
              "runtime import target differs from linked global")
    return size,alignment


def verify_evidence(folder, symbols, data, expected):
    report = json.loads((folder/"result.json").read_bytes())
    check(report["fileset"] is True and report["synthetic_fixture"] is False
          and report["physical_handoff"] == "HOLD" and report["boot_demonstrated"] is False,
          "expected a real KC in QEMU only")
    check(report.get("kernel_sha256",report.get("sha256")) == expected, "capture image digest drift")

    def verified(name):
        check(name == Path(name).name and name in report["files"], "missing manifest entry "+name)
        raw = (folder/name).read_bytes()
        check(report["files"][name] == digest(raw), "file hash mismatch "+name)
        return raw

    def read(stage):
        return json.loads(verified(stage+".json"))

    layout, advance = read("layout"), read("advance")
    check(report["advance"] == advance and layout["guest_memory_only"] is True
          and int(layout["kernel_base"],16) == LINK, "capture layout or continuation mismatch")
    args = verified("boot_args.bin")
    check(len(args) == 0x480 and digest(args) == layout["boot_args_sha256"], "boot argument digest")
    platform = read("platform")
    size_arg = report.get("guest_ram_bytes", 1 << 30)
    ram_size = int(size_arg,0) if isinstance(size_arg,str) else size_arg
    check(type(ram_size) is int and ram_size in KERNEL_PA and platform["ram"] == [RAM,ram_size]
          and int(report["_gDramBase"],16) == RAM and int(report["_gDramSize"],16) == ram_size,
          "guest RAM description mismatch")
    ram_end = RAM+ram_size
    base,pa,window,top = struct.unpack_from("<4Q",args,8)
    check(base == LINK and pa == KERNEL_PA[ram_size] == int(layout["kernel_pa"],16) and top == int(layout["top_pa"],16)
          and window == layout["window"] and RAM <= pa < top <= pa+window <= ram_end,
          "bootstrap interval outside guest RAM")
    cmdline = args[0x6c:].partition(b"\0")[0].decode("ascii")
    check(cmdline == layout["command_line"], "command line mismatch")
    order = advance["stages"]
    check([stage for stage in order if stage in STAGES] == list(STAGES), "missing or reordered ABI stages")
    baseline, points = None, {}
    for stage in (name for name in order if name in (*STAGES,EXTRA_STAGE)):
        regs, values = frame(read,stage,symbols,data,ram_end)
        size,align = geometry(values,cmdline,symbols)
        if baseline is None:
            baseline = values
        check(baseline == values, "global value or field coverage changed at "+stage)
        points[stage] = dict(sp=hex(regs["sp"]), sp_mod_alignment=regs["sp"] % align)
    result = dict(folder=folder.name, guest_ram_bytes=ram_size, kernel_pa=hex(pa),
                  result_sha256=digest((folder/"result.json").read_bytes()),
                  status="RUNTIME_GLOBALS_OBSERVED", guest_stop=advance.get("stop"),
                  values=baseline, import_pointer_observed="amfi_stack_slot" in baseline,
                  stages=points, attach_observation="NOT_CAPTURED")
    # machine_stack_attach(thread,stack) in osfmk/arm64/pcb.c. Match x0 at
    # _load_context to distinguish the actual first thread from other attaches.
    attaches = sorted(name[:-5] for name in report["files"] if name.startswith(ATTACH)
                      and name.endswith(".json") and not name.endswith(("-ramlog.json","-translations.json")))
    if attaches and LOAD in order:
        check(order.index(LOAD) < order.index(STAGES[0]) and
              all(name in order and order.index(name)<order.index(LOAD) for name in attaches),
              "attach/load order mismatch")
        load,_ = frame(read,LOAD,symbols,data,ram_end,False)
        matches = []
        for name in attaches:
            attach,_ = frame(read,name,symbols,data,ram_end,False)
            if attach["x0"] == load["x0"]:
                matches.append(attach["x1"])
        result["attach_hits"] = len(attaches)
        result["attach_observation"] = "NO_UNIQUE_THREAD_MATCH"
        if matches and len(set(matches)) == 1:
            base = matches[0]
            check(0xffffff8000000000 <= base <= MASK-size and base%PAGE == 0, "unexpected stack base")
            for row in points.values():
                sp = int(row["sp"],16)
                row["inside_first_stack"] = base <= sp < base+size
                if row["inside_first_stack"]:
                    row["offset_from_base"] = sp-base
                    row["bytes_from_top"] = base+size-sp
            check(points[STAGES[0]]["inside_first_stack"], "first thread SP outside matched allocation")
            # vm_kern.c reserves two lower guard pages. vm_map_store.c aligns
            # after one guard. Treat the observed usable base as a separate fact.
            result.update(attach_observation="THREAD_AND_SP_MATCH", stack_base=hex(base),
                          stack_top=hex(base+size), base_mod_alignment=base % align,
                          usable_base_aligned_to_stack_size=base%align == 0,
                          sp_mask_is_stack_offset=base%align == 0 and size == align)
    return result


def audit(candidate, stock=None, evidence=(), expected=CANDIDATE_SHA):
    current, symbols, data = image(candidate,expected)
    result = dict(candidate=current, captures=[], signature_validation="NOT_PERFORMED",
                  full_abi_qualified=False, boot_demonstrated=False, physical_handoff="HOLD")
    if stock:
        original, _, _ = image(stock,KC_SHA,True)
        check(all(original[k] == current[k] for k in ("slot_offset","member_uuid","import_name","arch")),
              "original member layout differs")
        result["stock"] = original
    for folder in evidence:
        result["captures"].append(verify_evidence(folder,symbols,data,expected))
    result["status"] = "RUNTIME_GLOBALS_OBSERVED" if evidence else "STATIC_ONLY"
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("candidate", type=Path)
    cli.add_argument("--stock", type=Path, help="Original 26C5035r kernelcache.decompressed")
    cli.add_argument("--sha256", default=CANDIDATE_SHA, help="Expected local paired KC digest")
    cli.add_argument("--evidence", type=Path, action="append", default=[], help="Saved QEMU folder, repeatable")
    cli.add_argument("--require-aligned",action="store_true",
                     help="Require positively matched and aligned first-thread stacks in every capture")
    args = cli.parse_args()
    try:
        result = audit(args.candidate,args.stock,args.evidence,args.sha256)
        if args.require_aligned:
            check(result["captures"] and all(
                c["attach_observation"]=="THREAD_AND_SP_MATCH" and
                c["import_pointer_observed"] and c["usable_base_aligned_to_stack_size"] and
                c["base_mod_alignment"]==0 and c["sp_mask_is_stack_offset"]
                for c in result["captures"]), "missing or misaligned first-thread stack")
    except (KeyError,IndexError,ValueError,TypeError,struct.error,OSError) as exc:
        print(json.dumps(dict(status="HOLD",reason=str(exc))))
        return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
