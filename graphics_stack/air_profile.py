"""Extract Mesa's real table lookup and compare two compiled AIR target selectors."""
import json
import os
import re
import sys

from locks import AIR, HERE, MESA, REGS, require, sha


def fragment(text, start, end):
    left = text.index(start)
    right = text.index(end, left)
    return text[left:right]


def rebuild_headers(out, run):
    manifest = json.loads((out / "manifests/mesa_pin.json").read_bytes())
    xml = out / REGS / "xml"
    matched = []
    for name, row in manifest["generated_headers"].items():
        rebuilt = run([sys.executable, "-B", xml / "gen_header.py", "--rnn", xml,
                       "--xml", xml / row["xml_source"], row["mode"]])
        require(rebuilt == (out / REGS / "generated" / name).read_bytes(), "register header " + name)
        matched.append(name)
    require(len(matched) == 11, "generated header set")
    return matched


def device_lookup(out, run):
    # As in Mesa src/freedreno/{registers/adreno,common}/meson.build. Only
    # fd_dev_info_raw is needed. No debug options, IR3 code, or host overrides.
    xml = out / REGS / "xml"
    common = out / MESA
    gen = run([sys.executable, "-B", xml / "gen_header.py", "--rnn", xml,
               "--xml", xml / "adreno/a6xx.xml", "py-defines"])
    (out / "a6xx.py").write_bytes(gen)
    table = run([sys.executable, "-B", common / "freedreno_devices.py", "-p", out],
                extra={"PYTHONPATH": os.environ.get("PYTHONPATH", "")})
    (out / "freedreno_devices.h").write_bytes(table)
    c = (common / "freedreno_dev_info.c").read_text()
    # Keep Mesa's record declaration, generated const data and complete two
    # lookup functions. ARRAY_SIZE is the only utility macro they need.
    code = (
        '#include "freedreno_dev_info.h"\n#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n'
        + fragment(c, "struct fd_dev_rec {", '#include "freedreno_devices.h"')
        + fragment(table.decode(), "#define True true", "\nvoid\nfd_dev_info_apply_dbg_options")
        + fragment(c, "static bool\ndev_id_compare(", "\nstruct fd_dev_info\nfd_dev_info(")
    )
    (out / "lookup.c").write_text(code)
    run(["clang-22", "-std=gnu11", "-Wno-initializer-overrides", "-I", common, "-c", "lookup.c", "-o", "lookup.o"])
    return sha(table)


def apply_air_overlay(source):
    """No substitution of an A750 profile on A840 misses. Invalidate old compiler caches."""
    old = fragment(source, "    if (!info && is_a840) {\n        ctx->dev_id.chip_id = NM_AIR_CHIP_ADRENO_750;",
                   "        std::free(ctx);")
    new = """    const unsigned gen = info ? fd_dev_gen(&ctx->dev_id) : 0u;
    if (!info || gen != (is_a840 ? 8u : 7u) ||
        (is_a840 && (info->num_slices == 0 || info->num_slices != ((chip_id >> 4) & 15u)))) {
"""
    tag = "air-to-nir-v35-a840-"
    require(source.count(old) == 1 and source.count(tag) == 4, "AIR overlay revision")
    return source.replace(old, new).replace(tag, "air-to-nir-v35-opd2511-gen8-checked-")


def selectors(out, run):
    """Use the pinned source through profile resolution. No emulated IR3 success."""
    headers = rebuild_headers(out, run)
    table_sha = device_lookup(out, run)
    path = out / AIR / "src/air_to_nir_cabi.cpp"
    original = path.read_text()
    strict = apply_air_overlay(original)
    path.write_text(strict)
    for name, source in (("original-rev", original), ("checked-rev", strict)):
        revisions = re.findall(r'"(air-to-nir-v35-[^"]+)"', source)
        require(len(revisions) == 4 and len(set(revisions)) == 4, "AIR cache keys")
        (out / name).write_text(revisions[0])
    for name, source in (("upstream", original), ("strict", strict)):
        block = fragment(source, "    if (!out_compiler) return NM_AIR_ERR_INVALID_ARGUMENT;",
                         "    ctx->dev_info = *info;")
        # Stop right before handing the selected profile to the compiler.
        (out / (name + ".inc")).write_text(block + "\n#endif\n")
    run(["clang++-22", "-std=c++20", "-I", out / MESA, "-I", out / AIR / "include",
         "-I", out, HERE / "profile.cpp", "lookup.o", "-o", "profile"])
    result = run(["./profile"]).decode().splitlines()
    return dict(mesa_table_sha256=table_sha, patched_air_sha256=sha(path.read_bytes()),
                comparisons=result, identical_headers=headers, ir3_compiled=False)
