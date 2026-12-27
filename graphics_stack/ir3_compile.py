#!/usr/bin/env python3
"""Compile original AIR-metadata LLVM inputs with NativeMetal and unmodified Mesa IR3."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import resource
import struct

from frontend import container
import ir3_apple
from ir3_build import DECODER, UPSTREAM, build
from ir3_pass import REVISION
from locks import HERE, require, sha


def suite(bld, out, run):
    disasm, delay = (run([bld / path]) for path in UPSTREAM[:2])
    (out / "disasm.log").write_bytes(disasm)
    (out / "delay.log").write_bytes(delay)
    devices = re.findall(r"^Testing (.+?) [0-9a-f]{8}_[0-9a-f]{8}:", disasm.decode(), re.M)
    counts = Counter(devices)
    require(counts and disasm.rstrip().endswith(b"PASSED!") and
            len(devices) == disasm.count(b"Testing "), "upstream IR3 round trips")
    passes = re.findall(rb"^(\d+): PASS$", delay, re.M)
    require(passes and [int(v) for v in passes] == list(range(len(passes))) and
            b"FAIL" not in delay, "upstream IR3 delay tests")
    return dict(delay_passes=len(passes), disassembly_cases=len(devices), device_counts=dict(counts),
                disassembly_sha256=sha(disasm), delay_sha256=sha(delay))


def fixtures(out, run):
    ramp = (HERE / "ramp.ll").read_bytes()
    operation = b"fadd float %scaled, 0.125"
    require(ramp.count(operation) == 1, "fragment input variation")
    sources = {"ramp": ramp, "changed": ramp.replace(operation, b"fadd float %scaled, 0.375"),
               "fill": (HERE / "fill.ll").read_bytes()}
    grid = (HERE / "ir3_grid.ll").read_bytes()
    crop = grid.replace(b"%x, 3392", b"%x, 3391").replace(b"ult i32 %y, 2400", b"ult i32 %y, 2399")
    sources.update(grid=grid, crop=crop)
    results = {}
    for name, source in sources.items():
        (out / (name + ".ll")).write_bytes(source)
        run(["llvm-as-22", name + ".ll", "-o", name + ".bc"])
        compiled = (out / (name + ".bc")).read_bytes()
        magic, version, offset, size = struct.unpack_from("<4I", compiled)
        require((magic, version, offset) == (0x0b17c0de, 0, 20) and size >= 4 and
                offset + size <= len(compiled) and compiled[offset:offset+4] == b"BC\xc0\xde",
                "LLVM bitcode wrapper")
        results[name] = dict(input_sha256=sha(source), bitcode_sha256=sha(compiled))
    raw = (out / "fill.bc").read_bytes()
    (out / "fill.mtlb").write_bytes(container(raw))
    return results


def inspect(out, observed, *, apple=False):
    records = {}
    rejects = {}
    cache = {}
    other = {}
    for line in observed.decode().splitlines():
        key, *fields = line.split()
        if key == "shader":
            name, *numbers, checksum = fields
            require(name not in records, "duplicate shader")
            binary, asm, nir = ((out / (name + "." + ext)).read_bytes() for ext in ("ir3", "asm", "nir"))
            row = dict(zip(("stage", "bytes", "dwords", "blocks", "full_regs", "half_regs", "inputs",
                            "outputs", "bindings"), map(int, numbers), strict=True))
            require(len(binary) == row["bytes"] and checksum == sha(binary) and
                    len(binary) % 8 == 0 and any(binary), "IR3 binary vs reflection")
            require(asm.strip() and nir.strip(), "IR3 disassembly and NIR")
            records[name] = row | dict(sha256=checksum, asm_sha256=sha(asm), nir_sha256=sha(nir))
        elif key == "cache":
            name, checksum = fields
            require(name not in cache and re.fullmatch("[0-9a-f]{64}", checksum), "cache key")
            file, = (out / "shader-cache" / name).rglob("*.nmir3")
            require(file.stem == checksum, "cache path")
            cache[name] = checksum
        elif key == "reject":
            label, status = fields
            require(label not in rejects, "duplicate rejection")
            rejects[label] = int(status)
        else:
            require(key not in other, "duplicate observation")
            other[key] = fields
    require(other["link"] == ["2", "2", "6", "2", "2", "1", "0"], "varying linkage")
    require(other["profile"] == ["44050a31", "8", "3", "6"], "Mesa A840 selection")
    require(other["revision"][0].startswith(REVISION.decode()), "profile overlay revision")
    negatives = {"44050a01": -2, "44050a11": -2, "44050a21": -2, "44050001": -2,
                 "missing-entry": -4, "module-hash": -3}
    expected = {"vertex", "vertex2", "fragment", "fragment2", "compute", "wrapped", "grid", "crop"}
    if apple:
        negatives["apple-hash"] = -3
        expected.update(("apple", "air", "apple8"))
    require(rejects == negatives, "negative controls")
    require(records.keys() == expected, "shader coverage")
    require(records["vertex"]["sha256"] == records["vertex2"]["sha256"], "unchanged vertex stage")
    require(records["fragment"]["sha256"] != records["fragment2"]["sha256"], "changed fragment stage")
    require(records["compute"]["sha256"] == records["wrapped"]["sha256"], "container equivalence")
    require(other["compute"] == ["64", "1", "1", "0", "0", "2"], "compute layout")
    require(cache.keys() == records.keys() and cache["vertex"] != cache["fragment"] and
            cache["fragment"] != cache["fragment2"], "entry and payload cache separation")
    require(len(set(cache.values())) == len(cache), "unique compilation cache keys")
    require(other["layout-grid"] == other["layout-crop"] == ["16", "16", "1"], "grid reflection")
    limits = list(map(int, other["limits"]))
    require(limits == [65535, 65535, 65535, 1024], "IR3 compute limits")
    grids = {label: grid_layout(dim, limits, list(map(int, other["imm-" + label])))
             for label, dim in (("grid", (3392, 2400)), ("crop", (3391, 2399)))}
    if apple:
        def compare(name):
            # Same compiler client, different compilation ordinal in Mesa statistics.
            asm = (out / (name + ".asm")).read_bytes()
            cleaned, count = re.subn(rb"(?m)^; CL prog [0-9]+/1:", b"; CL prog #/1:", asm)
            require(count == 5, "IR3 program statistics")
            return records[name] | {"asm_sha256": sha(cleaned)}
        require(compare("apple") == compare("air") and
                records["apple"]["sha256"] == records["grid"]["sha256"] and
                records["apple"]["nir_sha256"] == records["grid"]["nir_sha256"], "Apple AIR equivalence")
        for name, tile in (("apple", 16), ("air", 16), ("apple8", 8)):
            layout = list(map(int, other["layout-" + name]))
            require(layout == [tile, tile, 1, 0, 0, 3], "Apple read-write binding and tile")
            words = list(map(int, other["imm-" + name]))
            grids[name] = grid_layout((3392, 2400), limits, words, tile=tile) | {"access": layout[-1]}
    return dict(limits=limits, grids=grids, shaders=records, rejected=rejects,
                cache_keys=cache, mesa_profile=other["profile"],
                compiler_revision=" ".join(other["revision"]), vs_fs=list(map(int, other["link"])),
                compute=list(map(int, other["compute"])))


def grid_layout(dim, limits, constants, *, tile=16):
    """Prove row coverage from the pinned fixture and the reflected immediate words."""
    width, height = dim
    pitch = 3392
    require(0 < width <= pitch and 0 < height <= 2400, "test viewport")
    require(tile in (8, 16), "unreviewed local size")
    x, y = (width + tile - 1) // tile, (height + tile - 1) // tile
    require(x <= limits[0] and y <= limits[1] and 1 <= limits[2] and tile * tile <= limits[3],
            "grid exceeds compiler limits")
    require(constants[:3] == [0, width, height] and
            constants[3:] == ([0x3fffffff, 0] if width == pitch else [pitch, 0x3fffffff]),
            "grid constants and stride")
    last = ((height - 1) * pitch + width) * 4
    require(last <= 32563200, "grid end")
    return dict(groups=[x, y, 1], local_size=[tile, tile, 1], constants=constants, pitch_pixels=pitch,
                last_exclusive_byte=last, covered=width * height, skipped=x * y * tile * tile - width * height)


def check_effects(out, *, apple=False):
    # Expect one changed immediate word, with the rest of the stage byte-identical.
    a, b = ((out / (name + ".ir3")).read_bytes() for name in ("fragment", "fragment2"))
    prev, new = struct.pack("<f", 0.125), struct.pack("<f", 0.375)
    require(a.count(prev) == 1 and a.index(prev) % 8 == 0 and a.replace(prev, new) == b,
            "fragment immediate")
    variants = [("grid", 3392, 2400), ("crop", 3391, 2399)]
    if apple:
        variants.extend((name, 3392, 2400) for name in ("apple", "air", "apple8"))
        first = (out / "apple.ir3").read_bytes()
        second = (out / "apple8.ir3").read_bytes()
        require(first == (out / "grid.ir3").read_bytes() == (out / "air.ir3").read_bytes(),
                "Apple and original LLVM byte agreement")
        require(first[2] == 4 and first[:2] + bytes([3]) + first[3:] == second,
                "group index shift specialization")
    for name, width, height in variants:
        nir = (out / (name + ".nir")).read_text()
        code = (out / (name + ".decoded")).read_text()
        shift = 3 if name == "apple8" else 4
        require(f"shl.b r48.w, (r)r48.x, {shift}\n" in code and
                f"workgroup_size: {1 << shift}, {1 << shift}, 1\n" in nir, "group index shift")
        require(nir.count("@store_ssbo") == 1 and nir.count(" = ult ") == 2 and
                all(f"load_const (0x{value:08x} " in nir for value in (width, height, 3392)) and
                re.search(r" = iand .*?\n.*?if %\d+ \{[^}]* = imul [^\n]+\(0xd40\)"
                          r"[^}]*@store_ssbo [^\n]*0xff345678", nir, re.S), "guarded NIR row store")
        branch = re.search(r"brao !p0\.x, !p0\.y, #l(\d+)\n", code)
        stride = "c0.x" if width == 3392 else "c0.z"
        require(branch and code.count("cmps.u.lt") == 2 and code.count("stib.") == 1 and
                re.search(r"mul\.u24 .*, " + re.escape(stride) + r"\n", code) and
                branch.end() < code.index("stib.") < code.index(f" l{branch[1]}:\n"),
                "IR3 branch around image store")
    return dict(fragment_changed_word=a.index(prev) // 4, guarded_stores=[v[0] for v in variants],
                linear_groups_required=127200, linear_full_frame_allowed=False)


def verify_words(raw, text):
    """Mesa prints a branch label with the same offset and bytes as its target."""
    labels, targets = set(), set()
    index = 0
    end = None
    for line in text.splitlines():
        match = re.fullmatch(r"\s*(\d+)\[([0-9a-f]{8})_([0-9a-f]{8})\]\s+(\S.*)", line)
        require(match, "decoder line format")
        n, hi, lo, instruction = match.groups()
        word = struct.pack("<II", int(lo, 16), int(hi, 16))
        require(int(n) == index and word == raw[index*8:index*8 + 8], "instruction stream")
        if instruction.endswith(":"):
            require(instruction == f"l{index}:" and index not in labels, "branch label")
            labels.add(index)
            continue
        targets.update(map(int, re.findall(r"#l(\d+)\b", instruction)))
        require(not re.search(r"unmatched|unknown|invalid|ERROR", instruction, re.I),
                "undecoded instruction")
        if end is not None:
            require(instruction.strip() == "nop" and not any(word), "nonzero instruction after end")
        elif re.search(r"\bend\b", instruction):
            end = index
        index += 1
    require(index * 8 == len(raw), "decoded byte count")
    require(end is not None, "shader terminator")
    require(labels == targets and all(i <= end for i in labels), "branch targets")
    return dict(instructions=index, labels=sorted(labels), end=end, padding=index - end - 1)


def decode(bld, out, run, observed):
    """Check every encoded 64-bit instruction using Mesa's standalone CLI."""
    executable = bld / DECODER
    for chip in ("44050a01", "44050a11", "44050a21"):
        run([executable, "-c", chip, "vertex.ir3"], reject=f"Unknown chip ID: {chip}".encode())
    results = {}
    for name, row in observed["shaders"].items():
        path = name + ".ir3"
        raw = (out / path).read_bytes()
        by_id = run([executable, "-c", "44050a31", path])
        by_name = run([executable, "-g", "Adreno (TM) 840", path])
        require(by_id == by_name and by_id, "IR3 profile selection")
        (out / (name + ".decoded")).write_bytes(by_id)
        results[name] = verify_words(raw, by_id.decode()) | dict(decoded_sha256=sha(by_id))
    return results


def run_all(args):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    apple = args.sdk_artifact is not None
    sdk = ir3_apple.stage(args.sdk_artifact, out) if apple else None
    bld, mesa, air, run = build(args, out)
    dynamic = run(["readelf", "-d", "probe"])
    (out / "dynamic.txt").write_bytes(dynamic)
    libraries = re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", dynamic.decode())
    require(libraries and not any(re.search(r"^lib(?:vulkan|drm|GL|EGL|OpenCL|LLVM)", n)
                                  for n in libraries), "unexpected graphics or JIT runtime")
    upstream = suite(bld, out, run)
    source = fixtures(out, run)
    extra = []
    if apple:
        source["apple"] = sdk
        extra.append("--apple")
    rows = run(["./probe", *extra])
    (out / "observed.txt").write_bytes(rows)
    observed = inspect(out, rows, apple=apple)
    decoded = decode(bld, out, run, observed)
    effects = check_effects(out, apple=apple)
    repeat = out / "repeat"
    repeat.mkdir()
    for path in [*out.glob("*.bc"), *out.glob("*.mtlb")]:
        (repeat / path.name).write_bytes(path.read_bytes())
    again = run([out / "probe", *extra], cwd=repeat)
    require(rows == again and observed == inspect(repeat, again, apple=apple), "fresh process reproducibility")
    harness = {f.name: sha(f.read_bytes()) for f in HERE.glob("ir3_*") if f.is_file()}
    for name in ("air_profile.py", "frontend.py", "locks.py", "sources.json"):
        harness[name] = sha((HERE / name).read_bytes())
    report = dict(host_only=True, fixture="synthetic three-slice compiler profile",
                  native_hardware_qualified=False, apple_compiler_input=apple, gpu_submission=False,
                  harness=harness, mesa=mesa, air=air, upstream=upstream, inputs=source,
                  libraries=libraries, results=observed, decoded=decoded, effects=effects, repeated=True)
    (out / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"upstream": upstream, "results": observed}, sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("native-metal", "supplement", "nir-patches", "mesa", "cache", "output"):
        p.add_argument("--" + flag, type=Path, required=True)
    p.add_argument("--meson", default="meson")
    p.add_argument("--sdk-artifact", type=Path)
    run_all(p.parse_args())
