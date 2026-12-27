#!/usr/bin/env python3
"""Compare NativeMetal TILE6_3 plane-view spans with Rust and A8xx descriptors offline."""
import argparse
from collections import Counter
import json
from pathlib import Path
import resource
import shutil
from xml.etree import ElementTree

from air_profile import device_lookup, fragment
from locks import AIR, GPU, HERE, MESA, REGS, WS, require, sha, stage, verified
from packets import CXX
from verify import runner

UMD = Path("objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm")
UMD_SHA = "75ff73c9d7b7191edb4bf7ee180db17af864d5d1bb192ebb767bd22954c93751"
HISTORICAL = "c89f53992e01853c5a755bb890eed52c589f437f76e9ea8e5bbe58948e70cd1f"


def extract(nm, out, run):
    objc = verified(nm / UMD, UMD_SHA)
    (out / UMD).parent.mkdir(parents=True, exist_ok=True)
    (out / UMD).write_bytes(objc)
    run(["patch", "-s", "-f", "-F0", "-o", "view.mm", UMD, HERE / "plane_views.patch"])
    upstream = objc.decode()
    patched = (out / "view.mm").read_text()
    anchor = "        // TILE6_3 allows full-surface format/swizzle reinterpret OR single-slice view"
    end = "    } else if (_hasMipLayout) {"
    # Include original mip/slice guards. Only a hardware sample count query is
    # represented by a host input. Both branches see the same inputs.
    bounds = fragment(upstream, "    if (levelRange.length == 0 || levelRange.location >= parentMips ||",
                      "    if ((textureType == MTLTextureTypeCube || textureType == MTLTextureTypeCubeArray)")
    (out / "bounds.inc").write_text(bounds)
    # Only a declaration is needed by the upstream freestanding batch header.
    (out / "syntax").mkdir()
    (out / "syntax/string.h").write_text('#include <stddef.h>\nextern "C" void *memcpy(void *, const void *, size_t);\n')
    for name, text, calls in [("original", upstream, 1), ("patched", patched, 2)]:
        branch = fragment(text, anchor, end)
        require(text.count(anchor) == 1 and branch.count("nm_v2_tex_hw_sample_count(self)") == calls,
                "TILE6_3 extraction")
        require(text.replace(branch, "") == upstream.replace(fragment(upstream, anchor, end), ""),
                "unrelated UMD change")
        (out / "syntax" / (name + ".inc")).write_text(branch)
        run(["clang++-22", "-std=c++20", "--target=arm64e-apple-macos15", "-ffreestanding",
             "-Werror", "-fsyntax-only", f'-DVIEW_BRANCH="{name}.inc"', "-I", "syntax", "-I", ".", "-I", "schema/include",
             "-I", GPU / "include", HERE / "plane_views.mm"])
        (out / (name + ".inc")).write_text(branch.replace("nm_v2_tex_hw_sample_count(self)", "samples"))
    air = (out / AIR / "src/air_to_nir_cabi.cpp").read_text()
    (out / "reflect.inc").write_text(
        fragment(air, "constexpr uint32_t kMtlDataNone", "uint32_t map_air_access_to_mtl")
        + fragment(air, "uint32_t map_air_tex_to_mtl_type(", "uint32_t parse_mtl_data_type_name(")
        + fragment(upstream, "static inline uint32_t nm_v2_map_tex_type(MTLTextureType tt)",
                   "static inline BOOL nm_v2_volatile_backing_purge_enabled"))
    return {"upstream_sha256": UMD_SHA, "patched_sha256": sha(patched.encode()),
            "arm64e_objcxx_syntax_only": True}


def build(out, run, rustc):
    flags = [rustc, "--edition=2024", "-Ccodegen-units=1", "-L", "."]
    for crate, path in [("native_metal_schema", "schema/rust"), ("metal_plan", "rust/metal-plan")]:
        dest = f"lib{crate}.rlib"
        run([*flags, "--crate-name", crate, "--crate-type", "rlib", path + "/src/lib.rs", "-o", dest])
        flags += ["--extern", crate + "=" + dest]
    run([*flags, HERE / "plane_views.rs", "-o", "planner"])
    rows = run(["./planner"])
    (out / "planner.txt").write_bytes(rows)
    run([*CXX, "-I", ".", "-I", AIR / "include", "-I", MESA, HERE / "plane_views.cpp",
         GPU / "src/descriptors_a740.cpp", GPU / "src/ubwc_a740.cpp", "lookup.o", "-o", "probe"])
    data = run(["./probe"])
    require(data == run(["./probe"]), "descriptor determinism")
    (out / "observed.txt").write_bytes(data)
    return rows, data


def decode(domain, words):
    values = {}
    require(len(words) == 16, "A8xx descriptor size")
    for reg in domain.findall("{*}reg32"):
        word = words[int(reg.attrib["offset"])]
        for node in reg.findall("{*}bitfield"):
            a = node.attrib
            if "DESC_SINGLE_PLANE" not in a.get("variants", "DESC_SINGLE_PLANE").split():
                continue
            lo, hi = (int(a.get("pos", a.get(k))) for k in ("low", "high"))
            values[a["name"]] = ((word >> lo) & ((1 << (hi - lo + 1)) - 1)) << int(a.get("shr", 0))
    return values


def inspect(out, rows, data):
    domain = ElementTree.parse(out / REGS / "xml/adreno/a8xx_descriptors.xml").find(
        "{*}domain[@name='A8XX_TEX_MEMOBJ']")
    layouts = {}
    for row in rows.splitlines():
        w, h, samples, dp, db, sp, sb, step = map(int, row.split())
        layouts[w, h, samples, step] = dp, db, sp, sb
    require(len(layouts) == 18, "Rust layout completeness")
    ranges = {(0, 1), (3, 1), (0, 4), (1, 2), (1, 3)}
    missing = {(k, fmt, r) for k in layouts for fmt in (252, 253) for r in ranges}
    counts = Counter()
    example = None
    for line in data.splitlines():
        fields = line.split()
        (w, h, samples, fmt, step, first, count, pitch, old_off, old_len, old_pitch,
         old_last, off, length) = map(int, fields[:14])
        key = w, h, samples, step
        missing.remove((key, fmt, (first, count)))
        dp, db, sp, sb = layouts[key]
        root_pitch, child_off, child_len = map(int, fields[14:17])
        require(root_pitch == dp and child_off == (count - 1) * step and
                child_len == (db if fmt == 252 else sb), "last child vs planner")
        require(old_last == (count == 1), "upstream nested view control")
        padded = step > min(k[3] for k in layouts if k[:3] == key[:3])
        depth = fmt == 252
        target = (first * step + (0 if depth else db),
                  (count - 1) * step + (db if depth else sb), dp if depth else sp)
        require((off, length, pitch) == target, "view span vs planner")
        mismatch = (old_off, old_len, old_pitch) != target
        require(mismatch == (padded or (depth and count > 1)), "upstream direct-view control")
        counts["upstream_range_or_pitch_mismatch"] += mismatch
        counts["upstream_last_child_rejected"] += old_last == 0
        counts["upstream_min_pitch_depth_array_mismatch"] += mismatch and not padded
        counts["views"] += 1
        words = [int(f, 16) for f in fields[17:]]
        before, after = words[:16], words[16:]
        require((before != after) == padded, "unexpected descriptor delta")
        counts["descriptors_changed"] += before != after
        for packed, offset, row_pitch in ((before, old_off, old_pitch), (after, off, pitch)):
            values = decode(domain, packed)
            expected = dict(WIDTH=w, HEIGHT=h, DEPTH=count, TYPE=1, FMT=0x4a if depth else 5,
                            TILE_MODE=3, TILE_ALL=1, FLAG=0, FLAG_LO=0, FLAG_HI=0, MIPLVLS=0,
                            SAMPLES={1: 0, 2: 1, 4: 2}[samples], TEX_LINE_OFFSET=row_pitch * 8,
                            ARRAY_SLICE_OFFSET=step)
            for name, want in expected.items():
                require(values[name] == want, f"A8xx {name} got {values[name]}, want {want}")
            require(values["BASE_LO"] | (values["BASE_HI"] << 32) == 0x180100000 + offset,
                    "A8xx plane base")
        if not padded and (w, h, samples, fmt, first, count) == (3392, 2400, 1, 252, 1, 3):
            example = dict(depth_bytes=db, stencil_bytes=sb, slice_stride=step, first=first,
                           layers=count, view_offset=off, original_bytes=old_len, patched_bytes=length,
                           original_last_child_accepted=bool(old_last))
    require(not missing and example and counts["views"] == 180, "view coverage")
    return dict(counts=dict(counts), example=example, planner_sha256=sha(rows),
                observations_sha256=sha(data), patched_views_checked=len(data.splitlines()),
                checked=["plane base", "layer count and pitch", "row pitch", "final child",
                         "standalone D32/S8", "AIR type mapping", "unchanged default registry limits"],
                negative_controls=["empty and past-end slices", "one-byte-short backing",
                                   "inconsistent array stride", "D32FS8 UBWC4", "unqualified chip"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-metal", type=Path, required=True)
    parser.add_argument("--mesa", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adreno-headers", type=Path, default=WS / "m1-work/peripherals/seed/Adreno740")
    parser.add_argument("--host-report", type=Path, help="optional sealed offline host-2 report")
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    rustc = shutil.which(args.rustc)
    require(rustc is not None, "rustc with edition 2024 required")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    run = runner(out)
    sources = stage(args.native_metal, args.mesa, args.adreno_headers, out)
    report = dict(scope="OFFLINE_ONLY", inputs=sources, hardware_qualified=False,
                  gpu_submission=False, ir3_compiled=False, topology="synthetic three slices",
                  objc=extract(args.native_metal, out, run), mesa_table_sha256=device_lookup(out, run),
                  harness={p.name: sha(p.read_bytes()) for p in sorted(HERE.glob("plane_views.*"))},
                  rustc=run([rustc, "--version"]).decode().strip(),
                  clang=run(["clang++-22", "--version"]).decode().splitlines()[0])
    if args.host_report:
        host = json.loads(verified(args.host_report, HISTORICAL))
        require(host["inputs"] == sources, "prior input pins")
        report["historical"] = host["historical"]
        report["historical_report_sha256"] = HISTORICAL
    report.update(inspect(out, *build(out, run, Path(rustc).absolute())))
    accepted, rejected, cap = map(int, run(["./planner", "registry"]).split())
    report["registry"] = dict(chains=accepted, quota_rejections=rejected, default_limit_bytes=cap)
    result = json.dumps(report, sort_keys=True, indent=2) + "\n"
    (out / "result.json").write_text(result)
    print(result, end="")


if __name__ == "__main__":
    main()
