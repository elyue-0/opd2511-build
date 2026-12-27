"""Offline CLANGPDB audit of the dual-map, EL1-vector cold entry.

Uses the existing PE and kernel checks. Only the new return edge is
interpreted here. No firmware is run, no live memory is read.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

from board_entry_memory import entry_paths as paths, pe_audit as pe
from board_entry_memory.pe_audit import need, sha
from m1.kernel_audit import audit_kernel
from m1.diagnostic import HISTORICAL

# These 16 slots occupy exactly one half of a 4 KiB RX page. Checking the
# entire padding rejects any unexpected instruction, even an unreachable one.
SLOT = struct.pack("<I", 0x14000000) + struct.pack("<I", 0xd503201f)*31
VECTORS = SLOT*16
MAP_BYTES = paths.WINDOW-paths.MAP
# Pinned reviewed instruction blocks. PC-dependent operands are checked
# separately, never ignored. Both targets have the same normalized blocks.
CAPTURE = "60056099beac233b6c3765ec0d4e6f15bb86f4c1d0b4aed136e7d2fd52f9ee4b"
LATE = "b7c4e47e4287f62334fe82f94753bfd259393b3131061cdedae917cd530bd3e9"
ROOM = "ce8c3c404d4f748f92139fccfc52a3056a52e94c8dbca02d90fb47a04a6ee9ea"
PRECHECK = "e18b0d4980ff0034ebab523db95604a9f1e251aabcce306692777ede0fe0ffb6"


# Object() calls B22MapOk, rejects non-code or XP regions and uses
# Pages() to check identity. Qemu specializes out the frame argument.
OBJECT = {
    "Board": (0x14c, 0x58, "342eaf8392a693d1b805e516cbfbcb7c525c44fb48a90b6a3501305ef65287f2"),
    "Qemu": (0x148, 0x54, "90ad4e0f8e6c8351279a7ae1fca2b33b241416ff599179ed12ac4c659225677e"),
}


def ops(ins, pc, expected):
    for i, line in enumerate(expected):
        at = pc+4*i
        need(ins.get(at, "").split(" <")[0] == line,
             f"expected {line} at {at:#x}, found {ins.get(at)}")


def dest(ins, pc, op="bl"):
    m = re.fullmatch(re.escape(op)+r" (0x[0-9a-f]+)(?: <.*>)?", ins.get(pc, ""))
    need(m, f"missing {op} at {pc:#x}")
    return int(m[1], 16)


def pinned(ins, text, pc, size, fixups, digest, label):
    # Only zero the selected relocation-bearing instructions in a host copy
    # AFTER independently verifying each opcode and its destination.
    off = pc-min(ins)
    need(0 <= off <= len(text)-size, "block extent: "+label)
    body = bytearray(text[off:off+size])
    for pos, (op, address) in fixups.items():
        need(dest(ins, pc+pos, op) == address, "relocation target: "+label)
        body[pos:pos+4] = bytes(4)
    need(sha(body) == digest, "linked instruction drift: "+label)


def scratch_page(data):
    # parse() has already enforced the sole writable, non-executable .data.
    op = struct.unpack_from("<I", data, 60)[0]+24
    n = struct.unpack_from("<H", data, op-18)[0]
    hdr = paths.one((p for p in range(op+240, op+240+n*40, 40)
                     if data[p:p+8] == b".data\0\0\0"), "PE scratch section")
    size, base, backed = struct.unpack_from("<III", data, hdr+8)
    scratch = base+size-MAP_BYTES
    need(scratch >= base+backed and scratch % 4096 == 0x850,
         "late map outside zero-initialized PE tail")
    return scratch


def service_calls(ins, text, worker, ebs, mem, scratch, vector, profile):
    """Bind both captures, the vector precheck and all three stack gates."""
    w = worker
    need(ebs == w+0x2d8, "unexpected Worker extent")
    capture = dest(ins, w+0x3c)
    late = dest(ins, ebs-0x60)
    room = dest(ins, w+0x28)
    obj = dest(ins, w+0xe4)
    need(mem == capture+0x4c and dest(ins, ebs-0x70) == dest(ins, ebs-0x4c) == room,
         "unexpected service calls")
    # Capture() copies and validates all descriptors, then calls B22MapOk.
    # Object() must use the very same validator for the code descriptor.
    validator = dest(ins, obj+0x28)
    pinned(ins, text, capture, 0x134, {0x128: ("bl", validator)}, CAPTURE, "Capture")
    pinned(ins, text, room, 0x40, {}, ROOM, "OpdBsRoom")
    obj_size, pages_offset, digest = OBJECT[profile]
    entry_bytes = dest(ins, w+0x1cc)
    pages = dest(ins, entry_bytes+pages_offset)
    pinned(ins, text, obj, obj_size, {0x28: ("bl", validator), obj_size-0x1c: ("bl", pages)},
           digest, "Object")
    # The late capture writes exclusively into Initial at the end of .data.
    # Key, version, count, stride, and every five-field row are compared,
    # followed by allocation, context end and stack guards. Pin the complete
    # reject branches, not just a subset of comparison instructions.
    reloc = {i: (f"adrp x{reg},", scratch & ~4095)
             for i, reg in ((0x14, 20), (0x38, 9), (0x50, 9),
                            (0x68, 9), (0xac, 10), (0xc4, 9))}
    reloc[0x20] = ("bl", capture)
    pinned(ins, text, late, 0x1a0, reloc, LATE, "Revalidate")
    need(vector % 4096 == 0x800, "expected upper half of RX page")
    pinned(ins, text, w+0x8c, 0x8c, {
        0: ("adrp x8,", vector & ~4095), 0x3c: ("adrp x20,", vector & ~4095),
        0x58: ("bl", obj)}, PRECHECK, "EntryVectorsOk")

    back = ebs-0x40
    ops(ins, w+0x24, [
        "mov x1, sp", f"bl {room:#x}", "tst w0, #0xff", f"b.eq {back:#x}",
        "ldr x0, [x19, #0x50]", "add x1, x19, #0x128", f"bl {capture:#x}",
        "tst w0, #0xff", f"b.eq {back:#x}"])
    ops(ins, ebs-0x78, [
        "mov x1, sp", "mov x0, x19", f"bl {room:#x}", "tst w0, #0xff", f"b.eq {back:#x}",
        "mov x0, x19", f"bl {late:#x}", "tst w0, #0xff", f"b.eq {back:#x}",
        "mov x1, sp", "mov x0, x19", f"bl {room:#x}", "tst w0, #0xff", f"b.ne {ebs-0x30:#x}",
        "add sp, sp, #0x70", "ldp x29, x30, [sp, #0x10]",
        "ldp x19, x20, [sp], #0x20", "ret"])
    need([p for p, q in paths.edges(ins) if q == late] == [ebs-0x60],
         "unexpected late map caller")
    # At the three firmware dispatches LR and the old SP have been saved by
    # the stack thunk, Worker uses 0x90 B, Capture 0x30 B and Revalidate 0x20 B.
    changes = {p-w:s for p,s in ins.items() if w <= p <= ebs and
               (re.match(r"\w+ sp,", s) or "[sp]," in s or "[sp," in s and s.endswith("!"))}
    need(changes == {0:"stp x19, x20, [sp, #-0x20]!", 12:"sub sp, sp, #0x70",
                     0x298:"add sp, sp, #0x70", 0x2a0:"ldp x19, x20, [sp], #0x20"},
         "worker stack updates")
    ops(ins, w, ["stp x19, x20, [sp, #-0x20]!", "stp x29, x30, [sp, #0x10]",
                 "add x29, sp, #0x10", "sub sp, sp, #0x70", "mov w8, #0x1010",
                 "mov w9, #0x1", "mov x19, x0", "strh w8, [sp, #0xe]",
                 "str x9, [x0, #0x38]"])
    ops(ins, ebs-0x1c, ["ldr x8, [x19, #0x10]", "ldr x9, [x19, #0x28]",
                       "add x8, x8, x20", "str x9, [x8, #0xc8]"])
    ops(ins, mem-0x14, ["add x1, x1, x10", "mov x2, x19", "mov x3, x21",
                         "mov x4, x20", "str x8, [x29, #0x10]", "blr x9"])
    return dict(capture=capture, map_checked=w+0x40, late_map=late, final_map=mem,
                final_map_return=mem+4, late_captured=late+0x24, late_checked=ebs-0x5c,
                map_scratch=scratch, vector_check=w+0x8c, room=room)


def takeover(ins, text, ebs):
    """Require two readbacks and terminal mismatch loops before status."""
    v = dest(ins, ebs+12, "adr x9,")
    start = v-min(ins)
    need(v % 2048 == 0 and 0 <= start <= len(text)-len(VECTORS)
         and text[start:start+len(VECTORS)] == VECTORS and text.count(VECTORS) == 1,
         "invalid or ambiguous EL1 fault vector table")
    error = dest(ins, ebs+48, "cbnz x0,")
    ops(ins, ebs-12, [
        "ldp x8, x0, [x19, #0x50]", "ldr x1, [x19, #0x128]", "ldr x8, [x8, #0xe8]",
        "blr x8", "mrs x20, DAIF", "msr DAIFSet, #0xf", f"adr x9, {v:#x}",
        "msr VBAR_EL1, x9", "isb", "mrs x10, VBAR_EL1", "cmp x10, x9",
        f"b.ne {ebs+32:#x}", "mrs x10, DAIF", "cmp x10, #0x3c0", f"b.ne {ebs+44:#x}",
        f"cbnz x0, {error:#x}", f"adr x9, {v:#x}", "add x10, x9, #0x800",
        "dc cvac, x9", "add x9, x9, #0x10", "cmp x9, x10", f"b.lo {ebs+60:#x}", "dsb sy"])
    post = dest(ins, ebs+100)
    ops(ins, ebs+92, ["mov x0, x19", "mov x1, x20", f"bl {post:#x}"])
    need(error == ebs+108 and dest(ins, ebs+88) == dest(ins, ebs-32), "trace or EBS error target")
    edges = set(paths.edges(ins))
    allowed = {(ebs+32, ebs+32), (ebs+44, ebs+44), (ebs+72, ebs+60)}
    need({(a,b) for a,b in edges if ebs-8 <= b <= ebs+100} == allowed and
         {a for a,b in edges if b == post} == {ebs+100}, "alternate entry at EBS return")
    need({(a,b) for a,b in edges if v <= b < v+2048} == {(k,k) for k in range(v,v+2048,128)},
         "branch into EL1 fault table")
    return dict(exit=ebs, raw=ebs+4, mask=ebs+8, vbar=ebs+16, vectors=v,
                status=ebs+48, failure=error, vector_clean=ebs+60, post=post)


def flow_audit(ins, text, scratch, profile):
    darwin, call = paths.entry_blob(ins, text)
    thunk, worker = paths.worker(ins, pages=80)
    slots = paths.dispatches(ins, thunk, darwin)
    ebs, mem = (paths.one((a for a,v in slots.items() if v==name), name)
                for name in ("ExitBootServices", "GetMemoryMap"))
    hold = paths.one((pc for pc,s in ins.items() if s=="wfe"), "hold loop")
    ops(ins, hold, ["wfe", f"b {hold:#x}"])
    sites = takeover(ins, text, ebs)
    sites.update(service_calls(ins, text, worker, ebs, mem, scratch, sites["vectors"], profile))
    failure = sites["failure"]
    failed_hold = dest(ins, failure+8)
    trace = dest(ins, ebs+88)
    ops(ins, failed_hold, ["stp x29, x30, [sp, #-0x10]!", "mov x29, sp",
                           f"bl {trace:#x}", f"bl {hold:#x}", "brk #0x1"])
    need(dest(ins, failure, "adrp x0,") == dest(ins, ebs+80, "adrp x0,") and
         all(re.fullmatch(r"add x0, x0, #0x[0-9a-f]+", ins[p])
             for p in (failure+4, ebs+84)), "invalid status trace")
    sites.update(worker=worker, hold=hold, darwin_call=call, darwin=darwin, branch=darwin+0xfc)
    def before(block=()):
        return paths.walk(ins, worker, {ebs,hold}, permit_return=True, map_site=mem, block=block)
    pre = before()
    need({mem,ebs} <= pre, "missing firmware dispatch")
    for cut in (worker+0x28, worker+0x3c, sites["vector_check"], ebs-0x70, ebs-0x60,
                sites["late_captured"], ebs-0x4c):
        need(ebs not in before({cut}), f"undominated service gate {cut:#x}")
    # All operations from raw through DSB (including the conditional
    # failure arm) are checked by takeover(). The original post-gates
    # remain mandatory on every path from the following instruction.
    resume = ebs+80
    success = paths.walk(ins, resume, {hold,darwin})
    error = paths.walk(ins, sites["failure"], {hold,darwin})
    need({hold,darwin,call,sites["post"]} <= success and hold in error and
         not {darwin,sites["post"],ebs,mem}.intersection(error), "invalid EBS outcome")
    need(not any(ins[p].startswith(("msr ", "at ", "dc ", "ic ")) or
                 ins[p].startswith("str w") and ins.get(p+4) == "dsb sy" for p in error),
         "unexpected EBS failure effect")
    need([s for p,s in ins.items() if s.startswith("msr ") and not darwin <= p < darwin+paths.SIZE]
         == ["msr PAR_EL1, x9", "msr DAIFSet, #0xf", "msr VBAR_EL1, x9"],
         "unexpected system register write")
    sites.update(paths.gate(ins, sites | {"mask":resume}, success, darwin, call))
    sites.update(paths.context(ins, sites | {"mask":resume}, success, darwin, profile))
    sites.update(pre_pcs=len(pre), success_pcs=len(success), failure_pcs=len(error))
    return sites, dict(Counter(slots.values()))


def review(data, ref, profile, meta, *, pe_digest):
    """Drop-in for entry_paths.review on the hardened pair only."""
    need(ref.digest != HISTORICAL, "historical debug-lock write")
    image = pe.audit_image(data, ref, pe_sha256=pe_digest, require_log=True)
    need(profile in ("Board","Qemu"), "unknown profile")
    title = "OPD_XNU_COLD_DIAGNOSTIC" if profile=="Board" else "OPD_ARMVIRT_ONLY XNU_COLD"
    need(data.count(title.encode("utf-16le"))==1, "target profile title")
    ins, text = paths.disassemble(data)
    serial = paths.uart(ins, profile)
    sites, protocol = flow_audit(ins, text, scratch_page(data), profile)
    args = pe.align(meta["vm_span"], 0x4000)
    entry = int(meta["entry_offset"], 16)
    top = args+0x4000
    need(meta["sha256"] == ref.digest and 0 < entry < meta["vm_span"] <= args < 64<<20,
         "entry bounds")
    sites["setup"], observed = paths.arguments(ins, sites["darwin_call"], args, entry, top)
    lines = {}
    darwin = sites["darwin"]
    for stride in (16,32,64,128,256):
        low, high = darwin & -stride, pe.align(darwin+paths.SIZE, stride)
        need(0 <= low < high <= image["image_bytes"] and (paths.PREFIX+top)%stride == 0 and
             sites["vectors"] % stride == 0 and len(VECTORS) % stride == 0, "cache extent")
        lines[stride] = [low, high]
    room = (80-40)*4096 - 16 - 0x90
    stack = dict(initial_map=room-0x30, late_map=room-0x20-0x30, exit=room)
    need(min(stack.values()) >= 128*1024, "firmware stack space")
    return dict(status="AARCH64_EL1_VECTOR_PATH_AUDIT_PASS", target=profile,
                pe_sha256=image["pe_sha256"], kernel_sha256=ref.digest, protocol_sites=protocol,
                pl011_sites=serial, sites=sites, darwin_code_sha256=paths.POC["CODE"],
                darwin_revision=paths.POC["REV"], code_cache_rva_half_open=lines,
                payload_cache_bytes=paths.PREFIX+top, args=observed,
                context={"K":"C->Window.Kernel","B":"C->OwnedBase","base_bias":paths.PREFIX},
                vector_table=dict(slots=16, slot_bytes=128, clean_stride=16, sha256=sha(VECTORS)),
                available_stack_bytes=stack, physical_handoff="HOLD",
                scope="Linked instructions under AAPCS64 and intact image assumptions. No board execution.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pe", type=Path, required=True)
    p.add_argument("--pe-sha256", required=True)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--target", choices=("Board","Qemu"), required=True)
    a = p.parse_args()
    print(json.dumps(review(a.pe.read_bytes(), pe.reference(a.kernel, a.sha256), a.target,
                            audit_kernel(a.kernel, require_standalone=True), pe_digest=a.pe_sha256), indent=2))
