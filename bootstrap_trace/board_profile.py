"""Correlate the board-only XNU logger instructions with archived observations.

Static code and address analysis only. No register injection, generated
board records, pixels, device access or inference of current permissions.
"""
import argparse
import json
import struct

from board_entry_memory import check as mem
from board_entry_memory.check import need
from bootstrap_trace.verify import PIXEL, REJECT, digest
from entry_board import checkpoint as pin, labels, run
from entry_telemetry import kernel
from m1 import diagnostic
from physical import check as archive


def archived():
    manifest = archive.read(archive.B28/"evidence/reservation-adjudication.json", archive.RANGES)
    sha = manifest["source_hashes"]["upload/bootenv.json"]
    return archive.read(archive.B8/"bootenv.json", sha), mem.third_observation(), sha


def check(code, boot, third):
    need(len(code) == diagnostic.LOG_SIZE, "logger length")
    def word(off):
        return struct.unpack_from("<I", code, off)[0]
    def exact(off, *values):
        need(all(word(off+i*4) == v for i, v in enumerate(values)), f"instruction drift at {off:#x}")
    def bne(off, target=REJECT):
        exact(off, 0x54000001 | (((target-off)//4 & 0x7ffff) << 5))
    def wide(off, reg, *, shift=0, pair=False):
        # Decode MOVZ Xd and the optional upper-halfword MOVK Xd. Do not
        # accept a W-register alias or another destination with the same value.
        def part(pc, opcode):
            op = word(pc)
            need(op & ~(0xffff << 5) == opcode | reg, f"constant constructor at {pc:#x}")
            return (op >> 5) & 0xffff
        low = part(off, 0xd2800000 | (shift//16 << 21)) << shift
        return low | (part(off+4, 0xf2a00000) << 16) if pair else low

    # Verify 64-bit source registers and compare widths as well as targets.
    exact(0x13c, 0xd53800a3, 0xd53be004, 0xd5380005, 0x531c7f60, 0x71002c1f)
    bne(0x150, 0x190)
    exact(0x190, 0x7100141f)
    bne(0x194)
    for off, source in ((0x15c, 5), (0x168, 3), (0x178, 4)):
        exact(off, 0xeb02001f | source << 5)
        bne(off+4)
    exact(0x18c, 0x14000000 | ((0x1e0-0x18c)//4))
    for off, field, reg in ((0x1e0, 16, 16), (0x1ec, 24, 17)):
        # LDR x0,[x19,#field] then CMP x0,x16 or x17 and B.NE reject.
        exact(off, 0xf9400260 | (field//8 << 10), 0xeb00001f | reg << 16)
        bne(off+8)
    midr, mpidr = wide(0x154, 2, pair=True), wide(0x164, 2, shift=16)
    hz = wide(0x170, 2, pair=True)
    center, stride = wide(0x180, 16, pair=True), wide(0x188, 17)
    regs = boot["cpu"]["registers"]
    need(midr == int(regs["MIDR_EL1"], 16) and not {"MPIDR_EL1", "CNTFRQ_EL0"} & regs.keys(),
         "B8 register provenance")
    values = third["readings"]
    need(third["fixed_center"] and third["xnu_tested"] is False and
         mpidr == int(values["mpidr"], 16) and hz == values["counter_hz"], "observer provenance")

    gop, fb = boot["gop"], boot["framebuffer"]
    w, h, pitch = (gop[name] for name in ("width", "height", "pixels_per_scanline"))
    base = int(gop["framebuffer_base"], 16)
    limit = base + gop["framebuffer_size"]
    left, top = (w-96)//2, (h-96)//2
    need(gop["status"] == "HOLD" and gop["framebuffer_access_authorized"] is False and
         fb["access_authorized"] is False and gop["pixel_format"] == 1 and
         fb["base"] == hex(base) and int(fb["end_exclusive"], 16) == limit and
         4*pitch == stride and pitch >= w >= 96 and h >= 96 and limit-base == h*stride and
         center == base+stride*top+4*left, "archived GOP and logger disagree")

    # Exact 6x6 addressing and store/readback loop from the linked code.
    exact(0x38c, 0xd2800006, 0xd280000f, 0xd2800007)
    exact(0x3ec, 0xd28000c0, 0x9b007cc9, 0x9b114129, 0xd2800300, 0x9b0024e9, 0xd28000ca,
          0xd280000b, 0xb86b6920, 0x12081c00, 0x2a080000)
    exact(PIXEL, 0xb82b6920, 0xd5033f9f, 0xb86b6922, 0x6b00005f)
    bne(0x424)
    exact(0x428, 0x9100116b, 0xf100617f, 0x54fffec3, 0x8b110129, 0xf100054a, 0x54fffe41,
          0x910004e7, 0xf10040ff, 0x54fffa83, 0x910004c6, 0xf10040df, 0x54fffa03)
    pixels = {center + (y*6+j)*stride + x*24+i*4 for y in range(16) for x in range(16)
              for j in range(6) for i in range(6)}
    expected = {base+4*((top+y)*pitch+left+x) for y in range(96) for x in range(96)}
    need(pixels == expected and len(pixels) == 9216 and base <= min(pixels)
         and max(pixels)+4 <= limit and not any(p % 4 for p in pixels), "pixel address bounds")
    return dict(b8_midr=hex(midr), observer_mpidr=hex(mpidr), observer_counter_hz=hz,
                tile_xy=[left, top], center=hex(center), stride=stride, last_word=hex(max(pixels)),
                distinct_words=len(pixels), pages_4k=len({p//mem.PAGE for p in pixels}),
                checked_rejection_branches=[hex(n) for n in (0x160, 0x16c, 0x17c, 0x1e8, 0x1f4)])


def review(spec=pin):
    need(spec.KERNEL == pin.KERNEL, "unexpected kernel")
    data, audit = kernel.admit(spec.MACH, pin.KERNEL)
    section = audit["memory"]["segment_copy"]["__TEXT_EXEC"]
    offset = audit["logger"]["offsets"]["_opd_bootstrap_log"] - section["offset"]
    need(0 <= offset <= section["copy"] - diagnostic.LOG_SIZE, "logger outside text")
    pos = section["source"] + offset
    code = data[pos:pos+diagnostic.LOG_SIZE]
    need(digest(code) == diagnostic.TEXT_SHA, "logger drift")
    images = {name: spec.SOURCE/run.REL/(name+"EntryLogger.efi") for name in ("Board", "Qemu")}
    target = labels.validate(spec.SOURCE, spec.MANIFEST, images)["targets"]["Board"]
    pe = mem.sealed(images["Board"], spec.BOARD)
    need(pe.count(data) == 1 and target["pe_sha256"] == spec.BOARD and target["log_id"] >> 28 == 0xb,
         "board kernel or label")
    boot, third, sha = archived()
    return dict(status="XNU_BOARD_PREDICATES_STATIC_ONLY", board_sha256=spec.BOARD,
                kernel_sha256=pin.KERNEL, log_id=hex(target["log_id"]), logger_sha256=digest(code),
                b8_sha256=sha, observer_id=third["label"], board_only=check(code, boot, third),
                execution=False, framebuffer_access=False, physical_handoff="HOLD",
                scope="Predicates agree with separate archived samples. Live values and mappings unknown.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--guarded", action="store_true")
    if cli.parse_args().guarded:
        from entry_board import guarded_checkpoint as selected
    else:
        selected = pin
    print(json.dumps(review(selected), indent=2))
