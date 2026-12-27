"""Resolve and replay the first seven C call edges of a standalone XNU link.

This is a passive observer plan. It never writes registers or starts a VM.
Only the archived normal image has the pinned continuation used by replay().
The terminal yellow diagnostic cannot substitute for this link.
"""
import argparse
from bisect import bisect_right
import json
import runpy
from pathlib import Path
import struct

from board_entry_memory import check as mem, prelog
from board_entry_memory.check import need
from bootstrap_trace.verify import digest
from entry_board.replay import registers
from m1.kernel_audit import audit_kernel

# The historical runner imports adt.py as top-level "adt". Avoid interning
# the same name as a namespace package when composing offline audits.
decode_kd = runpy.run_path(str(mem.ROOT / "adt/ramlog.py"))["decode_kd"]

HISTORY = mem.ROOT / "chain/test-gsws3hdj"
RECEIPT = "057a8e12f367f32fac1e11b5dcdba4ba4ad235d8bcc67e84452f3b88e0bcfe6f"
CALLS = ("_cpu_data_init", "_PE_init_platform", "_SecureDTInit", "_pe_identify_machine",
         "_ml_parse_cpu_topology", "_kernel_startup_bootstrap", "_arm_vm_init")
NESTED = CALLS[2:4]
EXTRA = ("_arm_init", "_ExceptionVectorsBase", "_const_boot_args", "_percpu_slot_cpu_data",
         "_kd_early_buffer", "_kd_early_index", "_kd_early_done", "_kd_early_overflow")
SOURCES = {
    "osfmk/arm/arm_init.c": "6ed63f2c48f6a307a4ec00c583016e5f3f94742a119318f57d891f28a8cb23fb",
    "pexpert/arm/pe_init.c": "adfdf3ede1b51363404f8aa801a59fe1e50066ab2f14b427c58e2e15eeb6a7ec",
}


def functions(raw, start, size):
    """Decode the LC_FUNCTION_STARTS ULEB deltas against __TEXT."""
    va, shift, delta, found = start, 0, 0, []
    for i, byte in enumerate(raw):
        delta |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            need(shift < 64, "oversized function delta")
            continue
        if not delta:
            need(not shift and found and not any(raw[i:]), "invalid function terminator")
            return found
        va += delta
        need(va % 4 == 0 and start < va < start+size, "function start outside link")
        found.append(va)
        shift = delta = 0
    raise ValueError("no function terminator")


def symbols(data, info):
    at, table, bounds = 32, None, None
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == 2:
            table = struct.unpack_from("<4I", data, at+8)
        if cmd == 0x26:
            need(size == 16 and bounds is None, "function command")
            pos, length = struct.unpack_from("<II", data, at+8)
            need(0 < length <= len(data)-pos, "function bounds")
            bounds = functions(data[pos:pos+length], mem.LINK, info["vm_span"])
        at += size
    need(bounds and table, "missing function boundaries or nlist")
    offset, n, strings, length = table
    wanted = {k.encode() for k in CALLS + EXTRA}
    result = {}
    for j in range(n):
        index, kind, _, _, va = struct.unpack_from("<IBBHQ", data, offset+16*j)
        if kind & 0xee != 0x0e:
            continue
        p = strings+index
        name = data[p:data.index(0, p, strings+length)]
        need(not name.startswith(b"_opd_bootstrap_"), "terminal logger has no C continuation")
        if name in wanted:
            key = name.decode()
            need(key not in result, "ambiguous early symbol")
            result[key] = va
    need(set(result) == set(CALLS + EXTRA), "missing early symbols")
    need(all(result[name] in bounds for name in (*CALLS, "_arm_init")), "C target boundary")
    return result, bounds


def plan(kernel=mem.KERNEL, expected=mem.KERNEL_SHA):
    info = mem.inspect_kernel(kernel, expected)
    data = mem.sealed(kernel, expected)
    audit = audit_kernel(kernel, require_standalone=True)
    need(audit["sha256"] == expected, "kernel drift")
    syms, starts = symbols(data, info)
    seg = info["segment_copy"]["__TEXT_EXEC"]
    text_va = mem.LINK + seg["offset"]

    def instruction(va):
        need(text_va <= va <= text_va+seg["copy"]-4 and not va%4, "non-executable call")
        return struct.unpack_from("<I", data, seg["source"]+va-text_va)[0]

    sites = {}
    for parent in ("_arm_init", "_PE_init_platform"):
        begin = syms[parent]
        i = bisect_right(starts, begin)
        need(i < len(starts), "missing end of caller")
        targets = {syms[name]: name for name in CALLS if (name in NESTED) == (parent == "_PE_init_platform")}
        for pc in range(begin, starts[i], 4):
            word = instruction(pc)
            if word >> 26 != 37:  # direct BL
                continue
            target = pc + 4*prelog.sx(word & 0x3ffffff, 26)
            if target in targets:
                sites.setdefault(targets[target], []).append(pc)
    need(set(sites) == set(CALLS) and all(len(sites[k]) == (2 if k == "_PE_init_platform" else 1)
                                          for k in sites), "ambiguous early call sites")
    # Both PE_init_platform(false, args) and the later PE_init_platform(true,...)
    # compile to direct calls. Only the former precedes arm_vm_init.
    for nested in (True, False):
        order = [sites[k][0] for k in CALLS if (k in NESTED) == nested]
        need(order == sorted(order), "caller order")
    need(sites["_arm_vm_init"][0] < sites["_PE_init_platform"][1], "late platform site")
    first = int(audit["first_cpu_va"], 16)
    need(syms["_arm_init"] == int(audit["arm_init_va"], 16), "arm_init symbol")
    prologue = [instruction(pc) for pc in range(first, int(audit["tcr_write_va"], 16), 4)]
    return dict(kernel_sha256=expected, symbols=syms, offsets=info["offsets"],
                startup_writes_oslar=any(op & ~31 == 0xd5101080 for op in prologue),
                call_pc={k: sites[k][0] for k in CALLS}, late_pe_call=sites["_PE_init_platform"][1],
                tcr_write_offset=int(audit["tcr_write_va"], 16)-mem.LINK, boot_tcr=int(audit["boot_tcr"], 16))


def transitions(p, regs, pa, args, top, tree_bytes, *, delayed=False):
    """Input snapshots must be authenticated separately by the caller."""
    s, off = p["symbols"], p["offsets"]
    root = pa+off["_bootstrap_pagetables"]
    stack = mem.LINK+off["_intstack_top"]
    need(type(delayed) is bool and (not delayed or p["startup_writes_oslar"] is False), "cold profile")
    initial_stack = pa+off["_intstack_top"] if delayed else stack
    before, after = regs["before_tcr"], regs["after_tcr"]
    need(before["pc"] == pa+p["tcr_write_offset"] == after["pc"]-4 and
         before["x1"] == after["TCR_EL1"] == p["boot_tcr"] != before["TCR_EL1"], "TCR transition")
    for row in (before, after):
        need(row["x30"] == s["_arm_init"] and row["x20"] == args and row["x23"] == pa and
             row["x25"] == root and row["sp"] == initial_stack and row["VBAR"] == pa+off["_LowExceptionVectorBase"]
             and not row["SCTLR"] & 0x1005, "pre-MMU context")
    target = regs["arm_init_target"]
    need(target["x0"] == mem.LINK+args-pa and target["pc"] == target["x30"] == s["_arm_init"]
         and target["sp"] == stack, "C entry KVA or stack")
    for name in ("arm_init_target", *CALLS):
        row = regs[name]
        need(row["VBAR"] == s["_ExceptionVectorsBase"] and row["TCR_EL1"] == p["boot_tcr"] and
             row["SCTLR"] & 0x1005 == 0x1005 and row["ESR_EL1"] == 0 and row["cpsr"] & 0x3cf == 0x3c4 and
             row["TTBR0_EL1"] == root and row["TTBR1_EL1"] == root+mem.PAGE, "C translation regime")
    parents = set()
    nested = set()
    for name in CALLS:
        row = regs[name]
        need(row["pc"] == s[name] and row["x30"] == p["call_pc"][name]+4, "wrong BL edge "+name)
        sp = row["sp"]
        need(mem.LINK+off["_intstack"] <= sp < stack and sp%16 == 0, "C stack span")
        (nested if name in NESTED else parents).add(sp)
    need(len(parents) == len(nested) == 1 and min(nested) < min(parents), "nested platform frame")
    need(regs["_cpu_data_init"]["x0"] == s["_percpu_slot_cpu_data"], "boot CPU argument")
    for name in ("_PE_init_platform", "_arm_vm_init"):
        need((regs[name]["x0"], regs[name]["x1"]) == (0, s["_const_boot_args"]), "early argument copy")
    dt = regs["_SecureDTInit"]
    need((dt["x0"], dt["x1"]) == (target["x0"]+mem.PAGE, tree_bytes) and
         regs["_pe_identify_machine"]["x0"] == s["_const_boot_args"], "early ADT handoff")
    vm, ret = regs["_arm_vm_init"], regs["vm_return"]
    need(ret["pc"] == vm["x30"] and ret["sp"] == vm["sp"] and ret["VBAR"] == target["VBAR"] and
         ret["SCTLR"] == target["SCTLR"] and ret["ESR_EL1"] == 0 and ret["cpsr"] & 0x3cf == 0x3c4 and
         (ret["TTBR0_EL1"], ret["TTBR1_EL1"]) == (top, top+mem.PAGE) and top > root and
         ret["TCR_EL1"] & ~63 == p["boot_tcr"] & ~63 and ret["TCR_EL1"] & 63 == 17,
         "post-arm_vm_init address space")
    return dict(stack_samples_below_top=[stack-min(parents), stack-min(nested)],
                bootstrap_roots=[hex(root), hex(root+mem.PAGE)], vm_roots=[hex(top), hex(top+mem.PAGE)],
                post_vm_tcr=hex(ret["TCR_EL1"]), vm_return_pc=hex(ret["pc"]))


def replay(folder=HISTORY):
    """Use only the selected, sealed ArmVirt records. No firmware path is followed."""
    result = json.loads(mem.sealed(folder/"result.json", RECEIPT))
    need(result["kernel_sha256"] == mem.KERNEL_SHA and result["physical_handoff"] == "HOLD" and
         not result["fileset"] and not result["synthetic_fixture"] and not result["boot_demonstrated"] and
         result["c_instruction_executed"] and tuple(result["c_stages"]) == CALLS, "wrong trace profile")
    for source, expected in SOURCES.items():
        mem.sealed(mem.WORK / "check4/xnu" / source, expected)

    def read(name):
        return mem.sealed(folder/name, result["files"][name])

    p = plan()
    regs = {}
    for key in ("before_tcr", "after_tcr", "arm_init_target", *CALLS, "vm_return"):
        name = key.lstrip("_")
        regs[key] = registers(folder, name)
        read(name+".json")
        read(name+".txt")
    args = int(result["args_pa"], 16)
    boot, tree = read("boot_args.bin"), read("qemu.adt")
    va, pa, size, top = struct.unpack_from("<4Q", boot, 8)
    need((va, size) == (mem.LINK, mem.WINDOW) and len(boot) == mem.ARGS_BYTES and
         struct.unpack_from("<QI", boot, 0x60) == (va+args-pa+mem.PAGE, len(tree)) and
         args+mem.PAGE+len(tree) <= top <= pa+mem.WINDOW-mem.PREFIX-2*mem.PAGE and
         digest(tree) == result["adt_va_sha256"], "archived arguments")
    state = transitions(p, regs, pa, args, top, len(tree))
    early = []
    for stage in ("kernel_startup_bootstrap", "arm_vm_init"):
        record = json.loads(read(stage+"-ramlog.json"))
        raw = read(stage+"-kdebug.bin")
        need(record["source"] == "QEMU_RSP_VA+QMP_PA" and record["stage"] == stage and
             int(record["pc"], 16) == regs["_"+stage]["pc"] and
             record["kdebug"] == "EARLY_RECORDS" and record["state"]["_kd_early_done"] == 0 and
             record["state"]["_kd_early_overflow"] == 0, "incomplete early records")
        for key in ("kd_early_buffer", "_kd_early_index", "_kd_early_done", "_kd_early_overflow"):
            chunk = record["reads"][key]
            addr = p["symbols"]["_"+key.lstrip("_")]
            data = raw if key == "kd_early_buffer" else bytes.fromhex(chunk["hex_bytes"])
            need(len(data) == chunk["size"] and digest(data) == chunk["sha256"] and
                 int(chunk["va"], 16) == addr and int(chunk["pa"], 16) == addr-va+pa, "Kdebug VA/PA")
            if key != "kd_early_buffer":
                need(record["state"][key] == int.from_bytes(data, "little"), "Kdebug index or flag")
        events = decode_kd(raw, record["state"]["_kd_early_index"])
        need(events == record["events"] and events[:len(early)] == early and
             len(events) > len(early), "lost early trace prefix")
        early = events
    need(early == result["trace_events"] and [e["text"] for e in early] ==
         ["kernel_startup_bootstrap", "tunables", "timeouts", "locks"] and
         all(a["ticks"] < b["ticks"] for a, b in zip(early, early[1:])), "early startup timeline")
    return dict(status="ARMVIRT_STANDALONE_EARLY_CALLS_VERIFIED", receipt_sha256=RECEIPT,
                kernel_sha256=mem.KERNEL_SHA, startup_writes_oslar=p["startup_writes_oslar"],
                arm_init_pc=hex(p["symbols"]["_arm_init"]), early_events=[e["text"] for e in early],
                call_sites={k: hex(v) for k, v in p["call_pc"].items()}, late_platform_call=hex(p["late_pe_call"]),
                scope="Historical ordinary link only. C stop locations and selected RAM reads. No board or EL0.",
                boot_demonstrated=False, physical_handoff="HOLD", **state)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--capture", type=Path, help="relocated historical test-gsws3hdj directory")
    cli.add_argument("--plan-only", action="store_true")
    cli.add_argument("--kernel", type=Path)
    cli.add_argument("--sha256")
    opt = cli.parse_args()
    if bool(opt.kernel) != bool(opt.sha256) or (opt.kernel and not opt.plan_only) or (opt.plan_only and opt.capture):
        cli.error("supply --kernel and --sha256 only together with --plan-only")
    if opt.plan_only:
        output = plan(opt.kernel, opt.sha256) if opt.kernel else plan()
    else:
        output = replay(opt.capture or HISTORY)
    print(json.dumps(output, indent=2))
