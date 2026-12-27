"""Static OPD2511 framebuffer footprint, checked against local evidence and the linked logger.

Reads pinned sources, the archived B19 capture, four map histories, retained
B25 trace, third experiment metadata and two linked images. No VM, device or
framebuffer access. Does not infer MMU-off bus or display behavior.
"""
import argparse
import json
from pathlib import Path
import re
import struct

from board_entry_memory import check as mem, entry_paths, pe_audit
from entry_telemetry import kernel
from m1 import diagnostic
from physical import check as old
from physical.check import need

PE = Path("workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/BoardEntryLogger.efi")
PKG = "Opd2511B22Pkg/"
POLICY = PKG + "Library/Policy.c"
COMMON = PKG + "Application/Common.c"
PAR = 0x4400000000000b00
THIRD = "1e6864758cc21f681a9105574720875daa3964b3a8f35c397e0198af710cab3e"


def logger_constants(data, review):
    pos = review["logger"]["offsets"]["_opd_bootstrap_log"]
    spans = review["memory"]["segment_copy"].values()
    src, = [s["source"] + pos - s["offset"] for s in spans
            if s["offset"] <= pos and pos+diagnostic.LOG_SIZE <= s["offset"]+s["copy"]]
    code = data[src:src+diagnostic.LOG_SIZE]
    need(old.sha(code) == diagnostic.TEXT_SHA, "unknown loop or logger drift")

    def imm(off, template, shift, width):
        word, = struct.unpack_from("<I", code, off)
        mask = ((1 << width)-1) << shift
        need(word & ~mask == template, "wrong operand at "+hex(off))
        return (word & mask) >> shift

    # The whole body hash already binds control flow. Re-read immediates
    # from the actual Board path, even if the source and VM constants differ.
    start = imm(0x180, 0xd2800010, 5, 16) | (imm(0x184, 0xf2a00010, 5, 16) << 16)
    stride = imm(0x188, 0xd2800011, 5, 16)
    y_pitch = imm(0x3ec, 0xd2800000, 5, 16)
    x_pitch = imm(0x3f8, 0xd2800000, 5, 16)
    count = imm(0x400, 0xd280000a, 5, 16)
    inc = imm(0x428, 0x9100016b, 10, 12)
    width = imm(0x42c, 0xf100017f, 10, 12)
    cols = imm(0x444, 0xf10000ff, 10, 12)
    rows = imm(0x450, 0xf10000df, 10, 12)
    # LDR W, preserve X, combine RGB, STR W, DSB SY, LDR W, compare.
    need(struct.unpack_from("<7I", code, 0x408) ==
         (0xb86b6920, 0x12081c00, 0x2a080000, 0xb82b6920, 0xd5033f9f, 0xb86b6922, 0x6b00005f),
         "pixel store and readback")
    need(y_pitch == count == 6 and x_pitch == width == 24 and inc == 4 and cols == rows == 16,
         "unexpected module geometry")
    visits = [start+(y_pitch*my+iy)*stride+x_pitch*mx+ix for my in range(rows)
              for mx in range(cols) for iy in range(count) for ix in range(0, width, inc)]
    return start, stride, visits


def footprint(gop, start, stride, visits):
    width, height = gop["width"], gop["height"]
    base, size = int(gop["framebuffer_base"], 16), gop["framebuffer_size"]
    need((width, height, gop["pixels_per_scanline"], gop["pixel_format"], gop["version"]) ==
         (3392, 2400, 3392, 1, 4096) and base == 0xfc800000 and stride == 4*width
         and stride*height == size == 0x1f0e000, "OPD2511 geometry")
    x, y = (width-96)//2, (height-96)//2
    need(start == base + y*stride + 4*x, "wrong center")
    lines = [(start+r*stride, start+r*stride+384) for r in range(96)]
    wanted = [a for lo, hi in lines for a in range(lo, hi, 4)]
    need(sorted(visits) == wanted and all(base <= a <= base+size-4 and not a%4 for a in visits),
         "omitted, repeated, unaligned or stray store")
    pages = {a & -4096 for a in visits}
    split = [i for i, (lo, hi) in enumerate(lines) if lo//4096 != (hi-1)//4096]
    need(len(pages) == 108 and len(split) == 12, "row coverage")
    return dict(gop_base=hex(base), gop_end_exclusive=hex(base+size), origin=[x, y],
                first=hex(start), last_word=hex(wanted[-1]), end_exclusive=hex(wanted[-1]+4),
                rows=96, row_bytes=384, stride=stride, pixels=len(visits), distinct_4k_pages=len(pages),
                crossing_row_indices=split, store_bytes=len(visits)*4, write_order_sha256=old.sha(
                    b"".join(struct.pack("<Q", a) for a in visits))), pages


def history(records, constants):
    board = mem.ROOT / "board"
    locks = old.read(board/"sources.json")["workspace"] | old.read(board/"intake_sources.json")

    def archived(path):
        return old.read(path, locks[str(path.relative_to(old.ROOT))])

    boot = archived(old.B8/"bootenv.json")
    bounds, pages = footprint(boot["gop"], *constants)
    low, top = int(bounds["gop_base"], 16), int(bounds["gop_end_exclusive"], 16)
    desc = (low, 0xff300000, 0, 0, 0x100f)
    need(boot["gop"]["status"] == "HOLD" and not boot["gop"]["framebuffer_access_authorized"]
         and int(boot["framebuffer"]["end_exclusive"], 16) == top, "B8 scope")
    evidence = old.B28/"evidence"
    b19 = archived(evidence/"b19-observed.json")
    pixel = old.read(old.match(records/"efi-test", "usb-*/pixel.json", b19["pixel_json_sha256"]))
    _, maps = mem.maps(records)
    maps["b19"] = pixel["memory_map"]
    for name, record in maps.items():
        need([row for row in old.decode(record) if row[0] < top and low < row[1]] == [desc],
             "frame descriptor "+name)
    deny = old.read(evidence/"reservation-adjudication.json", old.RANGES)["augmented_deny_metadata"]
    need(any(int(r["start"], 16) <= low < top <= int(r["end_exclusive"], 16) for r in deny),
         "missing framebuffer reservation")
    corner = pixel["pixel"]
    address = int(corner["address"], 16)
    need(corner == b19["pixel"] and b19["pre_ebs_only"] and corner["restore_verified"]
         and corner["direct_stores"] == 1 and int(corner["read_par"], 16) ==
         int(corner["write_par"], 16) == PAR | (address & -4096), "B19 single pixel")
    linear = pixel["linear"]["pages"]
    prior = {int(v["page"], 16) for v in linear}
    need(len(prior) == 16 and (address & -4096) in prior and not pages & prior
         and all(v["qualified"] and int(v["par"], 16) == PAR | int(v["page"], 16) for v in linear),
         "B19 PAR or corner scope")
    b25 = archived(evidence/"b25-observed.json")
    mem.sealed(evidence/"b25-user-reported-query.log", b25["transcript_sha256"])
    trace = b25["trace"]
    need(trace["status"] == "PASS" and "NO_EBS_NO_DIRECT_STORE" in trace["stages"]
         and trace["fields"]["REGION"] == bounds["origin"]+[96,96]
         and trace["fields"]["TILE"] == [low, constants[0]], "B25 extent")
    return dict(geometry=bounds, descriptor_maps=sorted(maps), descriptor_end=hex(desc[1]),
                descriptor_type=0, capability_bits=hex(desc[4]), b19_single_restore=hex(address),
                b19_translated_pages=len(prior), b19_center_pages=0, b25_pre_ebs=b25["operator_observation"],
                third=mem.third_observation())


def inherited_checks(folder, manifest):
    third = old.read(mem.THIRD/"review.json", THIRD)
    compared = []
    for path, names in ((COMMON, ("Translate","Pages","RegionPages","RawMatches","SnapshotReady")),
                        (POLICY, ("B22FrameOk","B22ParOk","B22ArchSame"))):
        earlier = mem.sealed(mem.THIRD/path, third["sources"][path]).decode()
        current = mem.sealed(folder/path, manifest["sources"][path]).decode()
        for name in names:
            pattern = r"^(?:STATIC )?(?:BOOLEAN|UINT64) "+name+r"\([^\n]*?\)\{.*?^\}"
            a, b = (re.findall(pattern, body, re.M|re.S) for body in (earlier,current))
            need(len(a) == 1 and a == b, "changed screening routine "+name)
            compared.append(name)
    return compared


def audit(path, sha256, folder, input_sha256, board_sha256, records=mem.ARCHIVE):
    manifest = old.read(folder/"input.json", input_sha256)
    need(manifest["kernel_sha256"] == sha256, "wrong kernel")
    data, review = kernel.admit(path, sha256)
    control = entry_paths.review(mem.sealed(folder/PE, board_sha256),
                                 pe_audit.reference(path, sha256), "Board", review["audit"],
                                 pe_digest=board_sha256)
    prior = history(records, logger_constants(data, review))
    return prior | dict(status="STATIC_BOARD_FOOTPRINT", kernel_sha256=sha256,
        board_sha256=board_sha256, input_sha256=input_sha256,
        unchanged_screening=inherited_checks(folder, manifest),
        prior_mmu_on_par_required=hex(PAR), darwin_code_sha256=control["darwin_code_sha256"],
        payload_cache_bytes=control["payload_cache_bytes"], physical_handoff="HOLD",
        live_center_par_observed=False, mmu_off_panel_tested=False, scanout_observed=False,
        scope="The full success path has this access set. No board execution, cache or scanout claim.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--integration", type=Path, required=True)
    cli.add_argument("--input-sha256", required=True)
    cli.add_argument("--board-sha256", required=True)
    cli.add_argument("--records", type=Path, default=mem.ARCHIVE)
    a = cli.parse_args()
    print(json.dumps(audit(a.kernel, a.sha256, a.integration, a.input_sha256,
                           a.board_sha256, a.records), indent=2))


if __name__ == "__main__":
    main()
