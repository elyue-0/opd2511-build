#!/usr/bin/env python3
"""Reproduce the compressed level-zero span defect using public source tables on the CPU."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import resource
import shutil
import tomllib

from air_profile import fragment
from locks import GPU, HERE, WS, require, sha, stage, verified
from packets import CXX
from plane_views import UMD, UMD_SHA
from verify import runner


def canonical(name):
    return name.replace("_", "").upper()


def formats(text):
    require("uint8_t width = 4, uint8_t height = 4" in text, "block defaults")
    rows = re.findall(r"block\(MTLPixelFormat((?:BC|EAC|ETC2)\w+),\s*(VK_FORMAT_\w+),\s*(\d+)\)", text)
    result = {canonical(mtl): (4, 4, int(n), vk) for mtl, vk, n in rows}
    require(len(rows) == len(result) == 24, "BC, EAC and ETC2 coverage")
    astc = re.findall(r"ASTC\((\d+),\s*(\d+)\)", text)
    require(len(set(astc)) == len(astc) == 14, "ASTC footprints")
    for mtl, vk in (("sRGB", "SRGB"), ("LDR", "UNORM"), ("HDR", "SFLOAT")):
        require(f"block(MTLPixelFormatASTC_##W##x##H##_{mtl}, VK_FORMAT_ASTC_##W##x##H##_{vk}_BLOCK, "
                "16, W, H)" in text, "ASTC macro")
        for w, h in astc:
            result[canonical(f"ASTC_{w}x{h}_{mtl}")] = int(w), int(h), 16, f"VK_FORMAT_ASTC_{w}x{h}_{vk}_BLOCK"
    return result


def reference(root, out):
    inputs = json.loads((HERE / "turnip_sources.json").read_text())
    repos = {}
    for rel, digest in inputs.items():
        owner, name, commit, path = rel.split("/", 3)
        repos.setdefault((owner + "/" + name, commit), {})[path] = verified(root / rel, digest).decode()
    release, = [(key, files) for key, files in repos.items() if "pins/turnipmetal.lock.toml" in files]
    (device, release_sha), lock = release
    ref = tomllib.loads(lock["pins/turnipmetal.lock.toml"])["source"]
    turnip = "yzddmr6/TurnipMetal"
    require(ref["url"] == f"https://github.com/{turnip}.git" and
            "PIN['commit']" in lock["tools/build-support/turnipmetal.py"], "release source lock")
    tm = repos[turnip, ref["commit"]]
    require("layersOfLevel:source.level slice:source.slice count:1" in tm["driver/Transfers.mm"] and
            "layersOfLevel:destination.level slice:destination.slice count:1" in tm["driver/Transfers.mm"],
            "reference single-level transfer")
    result = {"v1.0.0": release_sha, "source_files": len(inputs)}
    layouts = []
    for (repo, pin), files in repos.items():
        if pin == release_sha:
            continue
        separate = repo == turnip
        base = "" if separate else "userland/metal/"
        shader = files[base + "shader_abi.h"]
        abi = files["gpu_abi.h" if separate else "drivers/soc/gpu/Sm8750Gpu/gpu_abi.h"]
        chip = re.search(r"chipID = (0x[\da-f]+)", shader).group(1)
        bitcode = int(re.search(r"bitcodeVersion = (\d+)", shader).group(1))
        open_type = int(re.search(r"GpuOpenType = (0x[\da-f]+)", abi).group(1), 16)
        if separate:
            require("GpuOpenType = 0x41330000 | GpuAbiVersion" in abi, "GPU ABI encoding")
            open_type |= int(re.search(r"GpuAbiVersion = (\d+)", abi).group(1))
        result[repo] = dict(commit=pin, chip=chip, open_type=hex(open_type), bitcode=bitcode,
                            mesa=tomllib.loads(files["pins/mesa.lock.toml"])["source"]["commit"],
                            llvm=tomllib.loads(files["pins/metal-compiler.lock.toml"])["llvm"]["version"])
        if repo != device:
            layouts.append(formats(files[base + "driver/Formats.mm"]))
            by = files[base + "driver/Texture+Bytes.mm"]
            require("(region.size.height + info.blockHeight - 1) / info.blockHeight" in by and
                    "(region.size.width + info.blockWidth - 1) / info.blockWidth * info.blockBytes" in by,
                    "reference block row geometry")
    require(len(layouts) == 2 and layouts[0] == layouts[1], "TurnipMetal / AetherMetal disagreement")
    schema = (out / "schema/include/native_metal/resource_contract.h").read_text()
    numeric = {canonical(name): int(n) for name, n in re.findall(r"NM_FMT_(\w+)\s*=\s*(\d+)", schema)}
    table = {numeric[name]: (name, *info) for name, info in layouts[0].items()}
    require(len(table) == 66, "identity mapping")
    (out / "formats.txt").write_text("".join(
        f"{fmt} {bw} {bh} {bpb}\n" for fmt, (_, bw, bh, bpb, _) in sorted(table.items())))
    (out / "formats.json").write_text(json.dumps(table, sort_keys=True, indent=2) + "\n")
    return table, result


def extract(root, out, run):
    original = verified(root / UMD, UMD_SHA)
    (out / UMD).parent.mkdir(parents=True, exist_ok=True)
    (out / UMD).write_bytes(original)
    for source, patch, dest in ((UMD, "mip_copy", "fixed.mm"), (UMD, "plane_views", "view.mm"),
                                ("view.mm", "mip_copy", "combined.mm"), ("fixed.mm", "plane_views", "reverse.mm")):
        run(["patch", "-s", "-f", "-F0", "-o", dest, source, HERE / (patch + ".patch")])
    combined = (out / "combined.mm").read_bytes()
    require(combined == (out / "reverse.mm").read_bytes(), "UMD patch order")
    text, patched = original.decode(), (out / "fixed.mm").read_text()
    for decl in ("tex->_layerSizeBytes = mipLayout.layer_size_bytes;", "tex->_mipLayout = mipLayout;",
                 "tex->_hasMipLayout = YES;", "tex->_bytesPerRow = mipLayout.level_pitch[0];"):
        require(decl in text, "allocation fields")
    start = "    const BOOL isMsaaOrDsCopy ="
    end = "    if (isFullLevel0Slice0 && !d->_gpuReadOnly"
    guard = "            std::vector<NMV2CmdPhysAccess> acc;"
    require(text.replace(fragment(text, start, end), "") == patched.replace(fragment(patched, start, end), ""),
            "unrelated edits")
    for source, name, length in [(text, "before", "sliceBytes"), (patched, "after", "copyBytes")]:
        branch = fragment(source, start, end)
        args = re.findall(r"d->_res.token_kind, d->_res.token_flags, dOff,\s*(\w+)\);", branch)
        require(source.count(start) == 1 and args == [length] and "s->_res.token_flags, sOff," in branch
                and branch.count("= nm_v2_batch_blit_copy_buffer(") == 1, "extracted transfer arguments")
        # Observe exactly the three scalar arguments, with no runtime code after the guard.
        (out / (name + ".inc")).write_text(fragment(branch, start, guard) +
                                           "return {sOff, dOff, " + args[0] + "};\n}\n}\n")
    (out / "syntax").mkdir()
    (out / "syntax/string.h").write_text('#include <stddef.h>\nextern "C" void *memcpy(void *, const void *, size_t);\n')
    run(["clang++-22", "-std=c++20", "--target=arm64e-apple-macos15", "-ffreestanding",
         "-x", "objective-c++", "-fobjc-arc", "-Werror", "-fsyntax-only", "-I", "syntax", "-I", ".",
         "-I", "schema/include", "-I", GPU / "include", HERE / "mip_copy.hpp"])
    return dict(upstream=UMD_SHA, patch=sha((HERE / "mip_copy.patch").read_bytes()), fixed=sha(patched.encode()),
                combined_with_plane_views=sha(combined), arm64e_arc_branch_syntax=True)


def build(out, run, rustc):
    flags = [rustc, "--edition=2024", "-Ccodegen-units=1", "-L", "."]
    for crate, path in [("native_metal_schema", "schema/rust"), ("metal_plan", "rust/metal-plan")]:
        dest = f"lib{crate}.rlib"
        run([*flags, "--crate-name", crate, "--crate-type", "rlib", path + "/src/lib.rs", "-o", dest])
        flags += ["--extern", crate + "=" + dest]
    run([*flags, "--crate-type", "staticlib", "-Cpanic=abort", HERE / "mip_copy.rs", "-o", "libcheck.a"])
    gcc = ["g++", "-std=c++20", "-O2", "-UNDEBUG", *CXX[CXX.index("-I"):]]
    outputs = []
    for cxx, exe in [(CXX, "clang_check"), (gcc, "gcc_check")]:
        run([*cxx, "-I", ".", HERE / "mip_copy.cpp", GPU / "src/descriptors_a740.cpp",
             GPU / "src/ubwc_a740.cpp", "libcheck.a", "-ldl", "-lpthread", "-lm", "-o", exe])
        outputs.append(run(["./" + exe]))
    require(outputs[0] == outputs[1], "compiler disagreement")
    (out / "rows.txt").write_bytes(outputs[0])
    return outputs[0]


def inspect(table, data):
    counts = Counter()
    keys = set()
    examples = []
    for line in data.splitlines():
        fmt, w, h, mips, override, pitch, end, si, di, src, dst, before, after = map(int, line.split())
        name, bw, bh, bpb, vk = table[fmt]
        minimum = (((w + bw - 1) // bw * bpb + 63) // 64) * 64
        require(pitch == (override or minimum) and override in (0, minimum + 64), "row pitch")
        require(end == pitch * ((h + bh - 1) // bh), "block geometry")
        require((src, dst) == (si * before, di * before), "array offset")
        require((before > after == end) if mips > 1 else before == after >= end, "span regression")
        keys.add((fmt, w, h, mips, override, si, di))
        counts["mip_chains" if mips > 1 else "single_level"] += 1
        if mips > 1 and si == 1:
            counts["cpu_marker_pairs"] += 1
            if w in (3392, 4080) or (fmt == 130 and not override and w == 5):
                examples.append(dict(metal=name, vk=vk, width=w, height=h, levels=mips, pitch=pitch,
                                     from_slice=si, to_slice=di, src=src, dst=dst, old_bytes=before,
                                     new_bytes=after, next_level_offset=end))
    require(len(keys) == len(data.splitlines()) == 66 * 8 * 2 * 4 + 8, "case count")
    require(len(examples) == 3, "representative data")
    return dict(cases=len(keys), plan_pairs=len(keys), formats=len(table), counts=dict(counts),
                examples=examples, rows_sha256=sha(data))


def compare_reports(root, out, run, stage_info):
    """Compare prior sealed outcomes without re-emitting PM4 or rerunning full suites."""
    plane = json.loads(verified(root / "plane-3/result.json",
        "a74d24a367df62c9d16afe276f5c18089a804090ee26a8ebef69cf1dc549060d"))
    require(plane["inputs"] == stage_info and plane["patched_views_checked"] == 180 and
            plane["objc"]["patched_sha256"] == sha((out / "view.mm").read_bytes()), "prior view report")
    emitter = GPU / "src/emitter.cpp"
    run(["patch", "-s", "-f", "-F0", "-o", "bc.cpp", emitter, HERE / "bc_copy.patch"])
    result = {"plane_views": plane["patched_views_checked"]}
    for name, expected in (
        ("bc-clang-2", "910c771e22e41b66721cd3736192fb191f5f772d2a68e0d3b646019fe7d99c8d"),
        ("bc-gcc-2", "e1c53338e202d7685e60275f4a5974e13ffef6cd802d4d2ab08445d488bbef81")
    ):
        bc = json.loads(verified(root / name / "result.json", expected))
        require(bc["inputs"] == stage_info and bc["bc_copy_pass"] and not bc["full_suite_pass"] and
                bc["tests_sha256"] == sha((out / GPU / "tests/pm4_a740_test.cpp").read_bytes()) and
                bc["emitter_after"] == sha((out / "bc.cpp").read_bytes()), "prior BC report")
        result[name] = {}
        for mode in ("default", "slow"):
            old, new = (bc[k]["suite"][mode] for k in ("original", "patched"))
            fixed = "test_bc1_to_bc7_descriptors_layout_and_blits"
            require(old["isolated_named_cases"] == new["isolated_named_cases"] == 50 and
                    set(old["isolated_failures"]) - {fixed} == set(new["isolated_failures"]) and
                    "11689" in old["isolated_failures"][fixed] and new["returncode"] != 0, "prior suite")
            result[name][mode] = sorted(new["isolated_failures"])
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("native-metal", "mesa", "turnip", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--adreno-headers", type=Path, default=WS / "m1-work/peripherals/seed/Adreno740")
    p.add_argument("--rustc", default="rustc")
    p.add_argument("--prior", type=Path, help="sealed plane-3, bc-clang-2 and bc-gcc-2 report root")
    args = p.parse_args()
    rustc = shutil.which(args.rustc)
    require(rustc, "rustc with edition 2024 required")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    run = runner(out)
    stage_info = stage(args.native_metal, args.mesa, args.adreno_headers, out)
    table, refs = reference(args.turnip, out)
    umd = extract(args.native_metal, out, run)
    prior = compare_reports(args.prior, out, run, stage_info) if args.prior else None
    results = inspect(table, build(out, run, rustc))
    harness = {f.name: sha(f.read_bytes()) for f in sorted(HERE.glob("mip_copy.*"))}
    versions = [run([tool, "--version"]).decode().splitlines()[0] for tool in ("clang++-22", "g++", rustc)]
    report = dict(inputs=stage_info, references=refs, umd=umd, results=results,
                  prior_reports=prior, harness=harness, tools=versions,
                  host_only=True, native_plugin_built=False, pm4_emitted=False, device_access=False)
    (out / "result.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
