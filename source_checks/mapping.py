"""Table capacity by both L1 spans, plus the archived ordinary VM's actual mappings."""
import json
import re
import struct

from board_entry_memory.check import KERNEL_SHA, need, sealed
from offline.root_contract.prelink import COMPRESSED
from .compile import digest

RECEIPT = "057a8e12f367f32fac1e11b5dcdba4ba4ad235d8bcc67e84452f3b88e0bcfe6f"
PID_RECEIPT = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"
PID_STAGES = ("_kernel_bootstrap_thread", "_InitIOKit", "_img4_interface_register", "_bsd_init")
STAGES = ("_kernel_bootstrap_thread", "_InitIOKit", "_panic")

GROUPS = {"__start": (*PID_STAGES, "_arm_init", "_arm_vm_init", "_start_first_cpu", "_panic",
                      "_ml_parse_cpu_topology", "_load_init_program_at_path"),
          "_cpu_ttep": ("_PAGE_SHIFT_CONST", "_kernel_stack_size", "_unixnu_kernel_stack_shift",
                        "_bootstrap_pagetables", "_stack_addr_mask", "_kernel_stack_mask"),
          "_smsg_bufc": ("_page_size", "_page_mask")}


def geometry(abi, base, size):
    """Unslid MH_EXECUTE. The base is the aligned block, before the kernel prefix."""
    block, span = 1 << abi["l2"], 1 << abi["l1"]
    kva = abi["link"] & -block
    need(abi["shift"] == 12 and 0 < size and size % block == base % block == 0 and
         0 < base and base+size <= 1 << (64-(abi["boot_tcr"] & 63)) and
         kva+size <= 1 << 64, "unsupported or truncated mapping")
    identity, kernel = ((start % span + size + span - 1) // span for start in (base, kva))
    pages = 2 + identity + kernel
    return dict(base=hex(base), bytes=size, identity_l2=identity, kernel_l2=kernel, pages=pages,
                fits=pages*abi["page"] <= abi["pool"])


def c_budget(abi, mapped):
    """Model only the inherited DEVELOPMENT/DEBUG assertion. Input is a VA aperture."""
    span = 1 << abi["l1"]
    entries = 1 + (mapped + span - 1)//span
    used = 2 * (entries + 1)
    return dict(aperture_bytes=mapped, estimated_pages=used, source_reject=used > abi["pool"],
                units_corrected_reject=used > abi["pool"]//abi["page"])


def controls(abi):
    span, block = 1 << abi["l1"], 1 << abi["l2"]
    last = 16*span - ((abi["link"] & -block) % span)
    rows = [geometry(abi, 0x900000000, size) for size in (last, last+block, 16*span)]
    rows += [geometry(abi, 0x8ffe00000, 256 << 20)]
    need([r["pages"] for r in rows] == [34, 35, 35, 5] and
         [r["fits"] for r in rows] == [True, False, False, True], "capacity controls")
    estimates = [c_budget(abi, size) for size in (15*span, 15*span+block)]
    need([e["estimated_pages"] for e in estimates] == [34, 36] and
         not any(e["source_reject"] for e in estimates) and estimates[1]["units_corrected_reject"],
         "DEVELOPMENT/DEBUG estimate")
    return dict(assembly_geometry=rows, debug_va_estimates=estimates,
                debug_units="PAGES_COMPARED_WITH_BYTES", actual_overflow_observed=False)


def walk(abi, record, va, pa, root, limit, value, width):
    raw = bytes.fromhex(record["raw"])
    need(len(raw) == width and digest(raw) == record["sha256"] and
         int.from_bytes(raw, "little") == value, "runtime ABI value")
    page, = record["pages"]
    size, count = abi["page"], abi["entries"]
    need((int(page["va"], 16), int(page["pa"], 16), page["size"]) == (va, pa, width)
         and va % width == 0 and (va % size)+width <= size, "symbol translation bounds")
    table = root
    for i, (shift, (slot, desc)) in enumerate(zip((abi["l1"], abi["l2"], abi["l3"]),
                                                  page["path"], strict=True)):
        desc = int(desc, 16)
        need(root <= table < limit and int(slot, 16) == table + ((va >> shift) % count)*8 and
             desc & 3 == 3 and (i != 2 or desc & 0x400), "translation descriptor")
        table = desc & 0xfffffffff000
    need(table + va % size == pa, "translation does not reach linked symbol")


def check_pool(abi, layout, root, blob):
    """Check every used slot, sequential L2 assignment and all zero padding."""
    base = int(layout["base"], 16)
    block, page, n = 1 << abi["l2"], abi["page"], abi["entries"]
    need(layout["fits"] and len(blob) == abi["pool"], "table pool size")
    assigned = 2
    occupied = {}
    for i, start in enumerate((base, abi["link"] & -block)):
        for offset in range(0, layout["bytes"], block):
            va = start + offset
            l1 = i*page + 8*((va >> abi["l1"]) % n)
            if l1 not in occupied:
                occupied[l1] = (root + assigned*page) | 3
                assigned += 1
            l2 = (occupied[l1] & -page)-root + 8*((va >> abi["l2"]) % n)
            occupied[l2] = (base+offset) | 0x40000000000601
    need(assigned == layout["pages"] and occupied ==
         {i*8: v for i, (v,) in enumerate(struct.iter_unpack("<Q", blob)) if v}, "full bootstrap pool")
    return len(occupied)


def project(symbols, recorded):
    """Use independent recorded anchors in text, read-only data and common data."""
    projected, deltas = {}, {}
    for anchor, names in GROUPS.items():
        delta = int(recorded[anchor], 16)-symbols[anchor]
        need(delta >= 0 and delta % 4096 == 0, "unaligned section projection")
        deltas[anchor] = delta
        for name in (anchor, *names):
            projected[name] = symbols[name]+delta
            if name in recorded:
                need(projected[name] == int(recorded[name], 16), "inconsistent section "+name)
    return projected, deltas


def archive(folder, abi, symbols, tcr_pc, *, fileset=False):
    receipt_hash = PID_RECEIPT if fileset else RECEIPT
    receipt = json.loads(sealed(folder/"result.json", receipt_hash))
    need(receipt["kernel_sha256"] == (COMPRESSED[0] if fileset else KERNEL_SHA) and
         receipt["fileset"] is fileset and
         not receipt["synthetic_fixture"] and not receipt["boot_demonstrated"] and
         receipt["physical_handoff"] == "HOLD", "ArmVirt profile")

    def read(name):
        return sealed(folder/name, receipt["files"][name])

    def sample(name, pc):
        # Parse the exact bytes just authenticated, without importing a board runner.
        text = read(name+".txt").decode()
        values = {k: int(v, 16) for k, v in json.loads(read(name+".json")).items()}
        for key in ("pc", "sp", "cpsr", "x0", "x1", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x30"):
            label = f"X{int(key[1:]):02}" if key.startswith("x") else ("PSTATE" if key == "cpsr" else key.upper())
            raw, = re.findall(r"\b"+label+r"=([0-9a-fA-F]+)", text)
            need(int(raw, 16) == values[key], "inconsistent monitor sample "+name)
        need(values["pc"] == pc, "wrong stop "+name)
        return values

    extra = {}
    if fileset:
        follow = receipt["root_follow"]
        need(follow["root_mounted"] and follow["stop"] == "_panic", "expected APFS denial archive")
        symbols, deltas = project(symbols, json.loads(read("symbols.json")))
        tcr_pc += deltas["__start"]
        extra["section_deltas"] = {k: hex(v) for k, v in deltas.items()}
    args = read("boot_args.bin")
    need(len(args) == abi["args"], "boot_args length")
    va, pa, size, top = [struct.unpack_from("<Q", args, abi["BA_"+field])[0]
                         for field in ("VIRT_BASE", "PHYS_BASE", "MEM_SIZE", "TOP_OF_KERNEL_DATA")]
    block, page = 1 << abi["l2"], abi["page"]
    base, root = pa - (va % block), pa + symbols["_bootstrap_pagetables"] - va
    layout = geometry(abi, base, size)
    need(va == abi["link"] and size == (768 if fileset else 256) << 20 and layout["fits"] and top % page == 0 and
         pa <= root and root+abi["pool"] <= top and top+2*page <= base+size and
         root == int(receipt["root_pa"], 16) and
         pa+symbols["__start"]-va == int(receipt["entry_pa"], 16), "bootstrap and VM roots")
    pool = read("bootstrap.bin")
    slots = check_pool(abi, layout, root, pool)
    before = sample("before_tcr", pa+tcr_pc-va)
    after = sample("after_tcr", before["pc"]+4)
    need(before["TCR_EL1"] != before["x1"] == after["TCR_EL1"] == abi["boot_tcr"] and
         before["x25"] == after["x25"] == root and before["x23"] == pa and before["x24"] == size,
         "archived TCR write")
    target = sample("arm_init_target", symbols["_arm_init"])
    vm = sample("arm_vm_init", symbols["_arm_vm_init"])
    ret = sample("vm_return", vm["x30"])

    def regime(row, late):
        ttbr = top if late else root
        need(row["SCTLR"] & 1 and row["TTBR0_EL1"] == ttbr and row["TTBR1_EL1"] == ttbr+page and
             row["TCR_EL1"] == abi["user_tcr" if late else "boot_tcr"], "TCR / root transition")

    regime(target, False)
    regime(vm, False)
    regime(ret, True)
    data = {"_cpu_ttep": top+page, "_page_size": page, "_page_mask": page-1,
            "_kernel_stack_size": abi["stack"], "_PAGE_SHIFT_CONST": abi["shift"],
            "_unixnu_kernel_stack_shift": abi["stack_shift"], "_stack_addr_mask": abi["stack"]-1,
            "_kernel_stack_mask": (1 << 64)-abi["stack"]}
    stages = PID_STAGES if fileset else STAGES
    for stage in stages:
        regime(sample(stage, symbols[stage]), True)
        snapshot = json.loads(read(stage+"-translations.json"))
        need(int(snapshot["root"], 16) == top+page, "translation root")
        reads = snapshot["reads"]
        for key, value in data.items():
            field = key if key == "_cpu_ttep" else "abi."+key
            walk(abi, reads[field], symbols[key], pa+symbols[key]-va, top+page, base+size, value,
                 4 if key in ("_PAGE_SHIFT_CONST", "_unixnu_kernel_stack_shift") else 8)
    if fileset:
        # The later TTBR0 is no longer the early invalid root. No EL0 transition is assumed.
        fallback = sample("init_fallback", symbols["_load_init_program_at_path"])
        panic = sample("_panic", symbols["_panic"])
        ttbr0 = fallback["TTBR0_EL1"]
        task_root = ttbr0 & 0xfffffffff000
        need(top+2*page <= task_root < base+size and not ttbr0 % page, "late TTBR0 root")
        for row in (fallback, panic):
            need(row["TTBR0_EL1"] == ttbr0 and row["TTBR1_EL1"] == top+page and
                 row["TCR_EL1"] == abi["user_tcr"] and row["cpsr"] & 15 == 4, "late EL1 regime")
        extra.update(fallback_and_panic_ttbr0=hex(ttbr0), fallback_and_panic_el=1)
    values = data | {key: hex(data[key]) for key in ("_kernel_stack_mask", "_cpu_ttep")}
    return dict(receipt_sha256=receipt_hash, geometry=layout, used_slots=slots,
                pool_sha256=digest(pool), bootstrap_roots=[hex(root), hex(root+page)],
                vm_roots=[hex(top), hex(top+page)], stages=stages, mapped_values=values,
                translations_checked=len(data)*len(stages), boot_demonstrated=False, **extra)
