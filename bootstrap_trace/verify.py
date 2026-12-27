"""Bind the frozen logger source, both embedded kernels and ArmVirt terminal state.

The CFG is deliberately limited to the digest-pinned direct cold branch and
logger. It assumes ordinary AArch64 execution with no externally injected PCs.
A still image is never classified as a successful terminal stop here.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from board_entry_memory import check as mem, prelog
from board_entry_memory.check import need
from entry_board import checkpoint as pin, labels, run
from entry_telemetry import kernel, tcg
from m1 import diagnostic as diag

START = mem.WORK / "check4/xnu/osfmk/arm64/start.s"
PARK, REJECT = 0x45c, 0x464
PIXEL, COMPARE = 0x414, 0x420
# Relative offsets in the reviewed logger. Each conditional has an edge
# to the reject loop, including the comparison after the 9,216th store.
WALK_FAILURES = (0x220, 0x22c, 0x234, 0x248, 0x24c, 0x258)
CORNERS = (0x290, 0x2b0, 0x2c0, 0x2d0)


def digest(blob):
    return sha256(blob).hexdigest()


def assemble():
    """Resolve the local branch relocation with LLVM, independent of Apple's link."""
    startup = mem.sealed(START, diag.START_SHA).decode()
    include = mem.sealed(diag.INCLUDE, diag.LOG_SHA)
    expanded = diag.instrument(diag.cold_probe(startup))
    need(expanded.count(diag.ANCHOR + include.decode() + "\n\n\tb\t\tcommon_start\n") == 1,
         "cold insertion point")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["llvm-mc-22", "--triple=aarch64-none-elf", "--filetype=obj", "-o", "log.o"],
                       input=include, check=True, cwd=tmp)
        subprocess.run(["ld.lld-22", "--image-base=0", "-Ttext=0", "--oformat=binary",
                        "-o", "log.bin", "log.o"], check=True, cwd=tmp)
        code = (Path(tmp) / "log.bin").read_bytes()
    need(len(code) == diag.LOG_SIZE and digest(code) == diag.TEXT_SHA, "source assembly changed")
    return code, digest(expanded.encode())


def successors(pc, ins):
    """Only direct transfers in this pair of pinned text ranges are admissible."""
    if ins >> 26 == 5:  # B
        return (pc + 4 * prelog.sx(ins & 0x3ffffff, 26),)
    if ins & 0xff000010 == 0x54000000 or ins & 0x7e000000 == 0x34000000:  # B.cond / CBZ / CBNZ
        return pc + 4, pc + 4 * prelog.sx(ins >> 5 & 0x7ffff, 19)
    if ins & 0x7e000000 == 0x36000000:  # TBZ / TBNZ
        return pc + 4, pc + 4 * prelog.sx(ins >> 5 & 0x3fff, 14)
    need(ins >> 26 != 0x25 and ins & 0xfe000000 != 0xd6000000 and ins >> 24 != 0xd4,
         "call, indirect branch or exception")
    return (pc + 4,)


def reachable(graph, start, block=None):
    pending, seen = [start], set()
    while pending:
        here = pending.pop()
        if here in seen or here == block:
            continue
        need(here in graph, "escaped diagnostic range")
        seen.add(here)
        pending.extend(graph[here])
    return seen


def flow(offsets, cold, code):
    start = offsets["__start"]
    first, logger = offsets["_start_first_cpu"], offsets["_opd_bootstrap_log"]
    # Work in signed logger-relative PCs so the two disjoint Mach-O ranges
    # cannot accidentally acquire a fall-through edge across their gap.
    words = {p - logger: op for p, op in cold.items()}
    words.update((4*i, op) for i, (op,) in enumerate(struct.iter_unpack("<I", code)))
    entry = start - logger
    need(first - logger == -diag.COLD_BYTES and words[-4] == 0xd5033b9f and
         offsets["_opd_bootstrap_park"] == logger + PARK and
         offsets["_opd_bootstrap_reject"] == logger + REJECT, "entry extents")
    graph = {p: successors(p, op) for p, op in words.items()}
    need(graph[entry] == (first - logger,), "wrong direct entry")
    for p in (PARK, REJECT):
        need(words[p] == 0xd503205f and reachable(graph, p) == {p, p+4}, "nonterminal WFE")
    seen = reachable(graph, entry)
    need(set(range(0, len(code), 4)) <= seen, "unreachable logger instructions")
    need(all(graph[p] == (p+4, REJECT) for p in (*WALK_FAILURES, *CORNERS, 0x424)),
         "missing walk, orange or readback rejection")
    need(graph[0x150] == (0x154, 0x190) and graph[0x18c] == (0x1e0,), "profile fork")
    need([words[p] for p in range(0x414, 0x424, 4)] ==
         [0xb82b6920, 0xd5033f9f, 0xb86b6922, 0x6b00005f], "store, barrier, readback, compare")
    stores = [p for p, op in words.items() if p < 0 and op in (0xf8008420, 0xf900014c, 0xf800854c)]
    need(len(stores) == 5, "cold table store sites")
    # A necessary site is established by cutting its outgoing and incoming
    # edges. This alone does not prove the number of iterations. The concrete
    # table model and byte-for-byte VM checks below supply that separate test.
    required = [*stores, -4, 0, 0x12c, 0x138, 0x13c, 0x140, 0x144, 0x150,
                0x1e8, 0x1f4, 0x214, 0x23c, *WALK_FAILURES, 0x268, 0x270,
                *CORNERS, 0x2e0, 0x314, 0x328, 0x348, 0x378, 0x37c, 0x384, 0x388]
    for p in required:
        need(PIXEL not in reachable(graph, entry, p), f"pixel reachable without gate {p:#x}")
    for p in (PIXEL, 0x418, 0x41c, COMPARE, 0x424, 0x458):
        need(PARK not in reachable(graph, entry, p), f"park without readback gate {p:#x}")
    # The board arm (label class 0xb) must pass all three register tests.
    for p in (0x160, 0x16c, 0x17c):
        need(graph[p] == (p+4, REJECT) and PIXEL not in reachable(graph, 0x154, p),
             "board profile guard")
    need(REJECT in reachable(graph, PIXEL) and PARK in reachable(graph, PIXEL),
         "pixel cannot reach both terminal paths")
    return dict(cold_store_sites=len(stores), required_sites_before_pixel=len(required),
                logger_instructions=len(code)//4, park_after_readback=True,
                reject_possible_after_store=True, no_cold_fallthrough=True)


def hmp(path):
    text = path.read_text()
    values = re.findall(r"\bX([0-9]{2})=([0-9a-fA-F]+)", text)
    need(len(values) == 31 and {int(k) for k, _ in values} == set(range(31)),
         "incomplete or duplicated monitor registers")
    return {int(k): int(v, 16) for k, v in values}


def terminal_registers(x, regions, center, stride):
    # Check the four loop counters, data bit count, pixel readback and
    # addressing registers omitted from the minimal saved RSP snapshot.
    want = {1: 0x3c0, 3: 0, 4: 0, 5: 0xf0510, 6: 16, 7: 16, 8: 0xffff00,
            9: center+96*stride+15*24, 10: 0, 11: 24, 12: regions["root"] + mem.BOOT_TABLES,
            13: regions["root"]+mem.PAGE, 15: 196, 16: center, 17: stride,
            19: regions["args"]+tcg.RECORD, 20: regions["args"], 25: regions["root"], 27: 0}
    for k, v in want.items():
        need(x[k] == v, f"terminal x{k}")
    need(x[0] == x[2] and x[0] & 0xffffff == 0xffff00, "terminal pixel readback")


def audit(spec=pin):
    """Accept a checkpoint module with externally pinned PE and capture identities."""
    need(spec.KERNEL == pin.KERNEL, "only CI 52109868284 is supported")
    spec.witness(spec.CAPTURE)
    program = prelog.material(spec.MACH, pin.KERNEL, False)
    offsets, cold, _, _ = program
    source, staged = assemble()
    cfg = flow(offsets, cold, source)
    data, review = kernel.admit(spec.MACH, pin.KERNEL)
    r, payload = kernel.prepare(data, review, tcg.probe.LOW_DRAM)
    pos = r["log"] - r["pa"]
    need(source == payload[pos:pos+len(source)], "assembled instructions differ from Mach-O")
    images = {name: spec.SOURCE / run.REL / (name+"EntryLogger.efi") for name in ("Board", "Qemu")}
    ids = labels.validate(spec.SOURCE, spec.MANIFEST, images)["targets"]
    expected = dict(Board=spec.BOARD, Qemu=spec.VIRTUAL)
    for name, digest_hex in expected.items():
        pe = mem.sealed(images[name], digest_hex)
        need(pe.count(data) == 1 and pe.count(source) == 1, "kernel or logger not unique in "+name)
    record = run.read(spec.CAPTURE / "result.json")
    need(record["images"] == expected and record["kernel"] == pin.KERNEL and
         record["physical_handoff"] == "HOLD" and record["status"] == "ARMVIRT_EFI_XNU_COLD_PARK",
         "wrong guest identity")
    # Reuse replay code for RSP/HMP samples, untouched memory and exact pixels.
    folder = spec.CAPTURE / "Qemu"
    frame = tcg.FRAME
    tag = ids["Qemu"]["log_id"]
    image, _ = tcg.inputs(r, payload, frame, tag)
    before = (folder/"orange.bgrx").read_bytes()
    start = run.read(folder/"start.json")
    cold_vm = tcg.verify_firmware(folder, r, frame, image, before, label=tag,
                                  tcr=int(start["TCR_EL1"], 16), esr=int(start["ESR_EL1"], 16))
    kernel._check_context(folder, r, offsets)
    terminal_registers(hmp(folder/"terminal.txt"), r, frame+tcg.OFFSET, tcg.STRIDE)
    pages, _ = prelog.simulate(*program, r["pa"]-mem.PREFIX)
    expected, _ = prelog.expected(r["pa"]-mem.PREFIX, r["root"])
    table = bytearray(mem.BOOT_TABLES)
    for address, value in expected.items():
        struct.pack_into("<Q", table, address-r["root"], value)
    need(digest(table) == cold_vm["table_sha256"], "cold table model vs ArmVirt")
    need(record["stops"] == {k: hex(v) for k, v in r.items()} and
         record["entry"] == cold_vm["observation"]["entry"], "inconsistent guest record")
    spec.witness(spec.CAPTURE)
    return dict(status="LINKED_LOGGER_AND_ARMVIRT_TRACE_VERIFIED", source_sha256=diag.LOG_SHA,
                instrumented_start_sha256=staged, logger_sha256=digest(source), kernel_sha256=pin.KERNEL,
                board_pe_sha256=spec.BOARD, virtual_pe_sha256=spec.VIRTUAL, capture_sha256=spec.WITNESS,
                control_flow=cfg, board_labels=[hex(ids["Board"][k]) for k in ("panel_id", "log_id")],
                logger_offset=hex(pos), last_pixel_store_offset=hex(pos+PIXEL),
                armvirt=dict(stops={k: hex(r[k]) for k in ("entry", "first", "log", "park")},
                             tag=hex(tag), table_sha256=digest(table), pages_used=pages,
                             l2_blocks_each=cold_vm["l2_blocks_each"], verified_payload_bits=196),
                scope="Board is static only. ArmVirt park is from the captured terminal PC and registers.",
                board_execution_observed=False, screen_proves_park=False,
                arm_init_executed=False, physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--guarded", action="store_true", help="use the separately pinned vector takeover capture")
    if cli.parse_args().guarded:
        from entry_board import guarded_checkpoint as selected
    else:
        selected = pin
    print(json.dumps(audit(selected), indent=2))
