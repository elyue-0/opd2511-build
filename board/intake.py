"""Offline OPD2511 capture consistency. No physical approval or ADT output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from audit import HERE, WORKSPACE, evidence, load_json, require

sys.path.insert(0, str(HERE.parent))
from physical.check import decode as decode_map
from telemetry.decode import pair

B28 = WORKSPACE / "b28-board-scanout-continuity-v1"
B25 = WORKSPACE / "b25-visible-region-v1"
SCRATCH = WORKSPACE / "m1-work/board-audit"


def verify_sources():
    locks = load_json(HERE / "sources.json")["workspace"] | load_json(HERE / "intake_sources.json")
    for path, digest in locks.items():
        require(hashlib.sha256((WORKSPACE / path).read_bytes()).hexdigest() == digest, "drift: " + path)


def compile_frame(work):
    lib = B28 / "Opd2511B22Pkg/Library"
    exe = work / "frame_check"
    subprocess.run(["clang-22", "-std=c11", "-Werror", "-O2", "-fsanitize=undefined",
                    "-fno-sanitize-recover=all", "-I", str(B28 / "host-tests"), "-I", str(lib),
                    str(HERE / "frame_check.c"), str(lib / "BoardAdmission.c"), str(lib / "Policy.c"),
                    "-o", str(exe)], check=True, env={**os.environ, "TMPDIR": str(work)})
    return exe


def frame_record(boot):
    gop, table = boot["gop"], boot["memory_map"]
    rows = decode_map(table)
    width, height, pitch = (gop[k] for k in ("width", "height", "pixels_per_scanline"))
    base = int(gop["framebuffer_base"], 16)
    corner = base + 4 * ((height - 16) * pitch + width - 16)
    frame = struct.pack("<8Q", base, gop["framebuffer_size"], width, height, pitch,
                        gop["pixel_format"], gop["version"], corner)
    header = struct.pack("<4Q", len(rows), table["descriptor_size"], table["descriptor_version"],
                         int(table["fnv64"], 16))
    payload = b"".join(struct.pack("<I4x4Q", k, a, v, (b-a)//4096, flags) for a, b, k, v, flags in rows)
    return frame + header + payload


def display(boot, device, exe):
    gop = boot["gop"]
    require(gop["status"] == "HOLD" and gop["framebuffer_access_authorized"] is False
            and {key: gop[key] for key in device["gop"]} == device["gop"], "GOP scope or geometry")
    raw = frame_record(boot)
    result = subprocess.run([str(exe)], input=raw, capture_output=True, timeout=5)
    require(result.returncode == 0, "B28 board frame or descriptor mismatch")
    x, y, first, n = map(int, result.stdout.split())
    base, size, width, height, stride, fmt, _, corner = struct.unpack_from("<8Q", raw)
    require(4 * stride * height == size and int(boot["framebuffer"]["end_exclusive"], 16) == base + size,
            "B8 framebuffer span")
    d = B28 / "evidence"
    point, older, center = (load_json(d / f"b{i}-observed.json") for i in (19, 24, 25))
    pixel = point["pixel"]
    require(point["pre_ebs_only"] and int(pixel["address"], 16) == corner
            and pixel["restore_verified"] and pixel["direct_stores"] == 1 and
            point["original_rgb_hash"] == point["restored_rgb_hash"], "B19 pixel")
    require(older["board_frame"] == dict(width=width, height=height, stride=stride, format=fmt,
            base=hex(base), tile=hex(corner)), "B24 frame")
    query = (d / "b25-user-reported-query.log").read_bytes()
    require(hashlib.sha256(query).hexdigest() == center["transcript_sha256"], "B25 transcript")
    parser = runpy.run_path(str(B25 / "tools/trace_parser.py"))
    trace = parser["parse"](query.decode(), board=True, complete=True)
    require(trace == center["trace"] and trace["fields"]["REGION"] == [x, y, n, n] and
            trace["fields"]["TILE"] == [base, first], "B25 transcript vs B28 geometry")
    pages = {(first + (row * stride + col) * 4) // 4096 for row in range(n) for col in range(n)}
    return dict(b8_status=gop["status"], format=fmt, resolution=[width, height], row_bytes=stride*4,
                base=hex(base), end_exclusive=hex(base+size), b19_single_restored_pixel=hex(corner),
                b25_operator_pre_ebs=center["operator_observation"], b25_center=[x, y, n, n],
                center_first=hex(first), center_end_exclusive=hex(first+4*((n-1)*stride+n)),
                center_distinct_4k_pages=len(pages), live_mapping_verified=False)


def historical(exe):
    device, ids, _, dtb, _ = evidence(WORKSPACE)
    boot = load_json(WORKSPACE / "b8-admission-v1/evidence/bootenv.json")
    regs = boot["cpu"]["registers"]
    require("MPIDR_EL1" not in regs and "CNTFRQ_EL0" not in regs, "review new register evidence")
    # EDK2 MdePkg/Include/AArch64/AArch64.h AARCH64_PFR0_GIC, independent of GICD_PIDR2.
    feature = (int(regs["ID_AA64PFR0_EL1"], 16) >> 24) & 15
    rows = decode_map(boot["memory_map"])
    regs_gic = device["gic"]["reg"]
    overlaps = [sum(a < addr + size and addr < b for a, b, *_ in rows) for addr, size in regs_gic]
    return dict(scope="OPD2511 historical inputs only", physical_handoff="HOLD",
                physical_ebs="NOT_INDEPENDENTLY_VERIFIED", source_dtb_sha256_from_profile=dtb,
                b8=dict(el=boot["cpu"]["exception_level"], midr=regs["MIDR_EL1"], daif=regs["DAIF"],
                        pfr0_gic=feature, gic_sysregs_advertised=bool(feature),
                        descriptor_count=len(rows), gicd_gicr_descriptor_intersections=overlaps),
                cpu_node_suffixes=list(map(hex, ids)), android_timer_hz=device["generic_timer"]["android_dt_hz"],
                display=display(boot, device, exe),
                first_observation_fields=["stage", "mpidr", "hz", "daif", "map_hash", "tile_id"],
                deferred=["boot CPU and bus clocks for PE", "GICD_PIDR2, GICR_TYPER, ICC access",
                          "CNTV and INTID 27 delivery", "owned kernel window and independent post-EBS evidence"])


def observation(profile, data, expected, origin):
    """Check decoded fields. Pixels and a build ID cannot identify a device or prove EBS."""
    require(origin == "operator-OPD2511", "unsupported or unknown provenance")
    require(type(expected) is int and expected >> 28 == 0xd, "expected physical-profile build label")
    require(isinstance(data, dict) and "pre" in data, "missing pre-stage record")
    pre, post = data["pre"], data.get("post")
    require(set(data) == ({"pre"} if post is None else
            {"scope", "physical_handoff", "physical_ebs", "pre", "post"}), "unexpected record envelope")
    for stage, rec in enumerate([pre] if post is None else [pre, post], start=1):
        require(isinstance(rec, dict) and set(rec) == set(profile["first_observation_fields"])
                and all(type(v) is int for v in rec.values()), "optical fields")
        require(rec["stage"] == stage and rec["tile_id"] == expected, "stage or build label")
        require(0 < rec["map_hash"] < 1 << 64, "invalid map fingerprint")
        daif = rec["daif"]
        require((daif & ~0x3c0) == 0, "DAIF outside bits 9:6")
        if stage == 2:
            require((daif & 0xc0) == 0xc0, "stage 2 requires masked IRQ and FIQ")
        mpidr = rec["mpidr"]
        require(mpidr & (1 << 31) and not mpidr & ~0xc1ffffff and
                hex(mpidr & 0xffffff) in profile["cpu_node_suffixes"], "unsupported MPIDR")
        require(rec["hz"] == profile["android_timer_hz"], "counter differs from Android DT; review required")
    if post is not None:
        require(pair(pre, post, expected) == data, "unexpected optical provenance or authorization")
    return dict(origin_claim=origin, scope="decoded observations only, origin unverified",
                tile_id=hex(expected), mpidr_el1_candidate=hex(pre["mpidr"]),
                pre_paint_daif=pre["daif"], daif_at_exit_call=None,
                post_daif=None if post is None else post["daif"],
                pre_map_fingerprint=hex(pre["map_hash"]),
                post_map_fingerprint=None if post is None else hex(post["map_hash"]),
                stages=1 if post is None else 2, boot_affinity_candidate=hex(pre["mpidr"] & 0xffffff),
                counter_hz_candidate=pre["hz"], map_ownership_verified=False,
                physical_ebs="NOT_INDEPENDENTLY_VERIFIED", physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, help="telemetry.decode.pair JSON or a single pre record under pre")
    parser.add_argument("--tile-id", type=lambda s: int(s, 0))
    parser.add_argument("--origin")
    args = parser.parse_args()
    verify_sources()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        report = historical(compile_frame(Path(tmp)))
    if args.record:
        report["observation"] = observation(report, load_json(args.record), args.tile_id, args.origin)
    elif args.tile_id is not None or args.origin:
        parser.error("supply the record with its expected label and origin")
    print(json.dumps(report, indent=2))
