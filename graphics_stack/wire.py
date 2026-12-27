"""Compare Rust layout values with arm64e C++ static_asserts and a same-size negative."""
import re

from locks import ABI, require, sha


def constants(c_header):
    def upper(name):
        return re.sub("([a-z0-9])([A-Z])", r"\1_\2", name).upper()

    scalars = {}
    for prefix, rust in (("Method", "method::"), ("Params", "params_flags::"), ("Abi", "NATIVE_ADRENO_ABI_")):
        for suffix in re.findall(r"\bNativeAdreno" + prefix + r"(\w+)\s*=", c_header):
            scalars["NativeAdreno" + prefix + suffix] = rust + upper(suffix)
    require(sum(k.startswith("NativeAdrenoMethod") for k in scalars) == 21, "selector count")
    for c_prefix, rust_prefix in [
        ("MapFlag", "map_flag::"), ("Device", "device_flags::"),
        ("ManifestFlag", "manifest_flags::"), ("ManifestReason", "manifest_flags::REASON_"),
        ("AccessFlag", "access_flags::"), ("SubmitScoped", "NATIVE_ADRENO_SUBMIT_SCOPED_"),
    ]:
        for suffix in re.findall(r"\bNativeAdreno" + c_prefix + r"(\w+)\s*=", c_header):
            scalars["NativeAdreno" + c_prefix + suffix] = rust_prefix + upper(suffix)
    for name, rust in {
        "StatusPageType": "status_page::MEMORY_TYPE", "StatusPageMagic": "status_page::MAGIC",
        "StatusPageVer": "status_page::VERSION", "StatusIrqRetire": "status_page::FLAG_IRQ_RETIRE",
        "StatusPoisoned": "status_page::FLAG_POISONED", "StatusPreemption": "status_page::FLAG_PREEMPTION",
        "AccessPageCountMask": "access_flags::PAGE_COUNT_MASK", "NoteWords": "NATIVE_ADRENO_NOTE_WORDS",
    }.items():
        scalars["NativeAdreno" + name] = rust
    return scalars


def tunnel(out):
    # These constants are declared directly in the publisher, outside the wire header.
    src = out / "kmd/Adreno740/NativeAdrenoPublish.cpp"
    if not src.exists():
        return "", {}
    enums = re.findall(r"enum : UInt32 \{NativeAdreno(?:PluginOpenType|HandoffBase)=[^}]*\};",
                       src.read_text())
    require(len(enums) == 2, "NativeAdreno tunnel")
    fields = {name: "NATIVE_ADRENO_" + token for name, token in (
        ("NativeAdrenoPluginOpenType", "PLUGIN_OPEN_TYPE"),
        ("NativeAdrenoHandoffOpenType", "HANDOFF_OPEN_TYPE"),
        ("NativeAdrenoTunnelMagic", "TUNNEL_MAGIC"),
        ("NativeAdrenoHandoffBase", "HANDOFF_BASE"),
        ("NativeAdrenoScanoutType", "SCANOUT_TYPE"),
    )}
    return "using UInt32 = uint32_t;\n" + "\n".join(enums) + "\n", fields


def expressions(c_header, rs):
    """Use each binding's real field types and match the one spelling difference."""
    fields = {}
    structs = dict(re.findall(r"pub struct (NativeAdreno\w+) \{([^}]+)\}", rs))
    require(len(structs) == 30, "Rust NativeAdreno records")
    aliases = {("NativeAdrenoAbiSurfaceGenReply", "surface_gen"): "gen"}
    for name, body in structs.items():
        fields[f"sizeof({name})"] = f"size_of::<{name}>()"
        fields[f"alignof({name})"] = f"align_of::<{name}>()"
        for field, ty in re.findall(r"pub (\w+): ([^,]+),", body):
            c_field = aliases.get((name, field), field)
            fields[f"offsetof({name}, {c_field})"] = f"offset_of!({name}, {field})"
            fields[f"sizeof({name}::{c_field})"] = f"size_of::<{ty}>()"
    scalars = constants(c_header)
    return fields | scalars, len(structs), len(scalars)


def compare(out, run, rustc):
    header = (out / ABI).read_text()
    rs = (out / "rust/backend-xnu-adreno/src/abi.rs").read_text()
    mapping, n_structs, n_scalars = expressions(header, rs)
    transport, fields = tunnel(out)
    mapping.update(fields)
    n_scalars += len(fields)
    prelude = """use backend_xnu_adreno::abi::*;
use std::mem::{size_of, align_of, offset_of};
fn main() {
"""
    (out / "wire.rs").write_text(prelude + "".join(
        '    println!("{}", ' + expr + ');\n' for expr in mapping.values()) + "}\n")
    run([*rustc, "wire.rs", "-o", "wire"])
    values = [int(s) for s in run(["./wire"]).splitlines()]
    require(len(values) == len(mapping), "complete Rust probe")
    static = "".join(f'static_assert({expr} == {v}, "{expr}");\n'
                     for expr, v in zip(mapping.keys(), values, strict=True))
    source = '#include <stddef.h>\n#include "' + ABI + '"\n' + transport + static
    (out / "wire.cpp").write_text(source)
    cmd = ["clang++-22", "--target=arm64e-apple-ios27.0", "-ffreestanding",
           "-std=c++20", "-Werror", "-fsyntax-only"]
    run([*cmd, "wire.cpp"])
    # Deliberately exchange equal-width fields. A sizeof-only check would miss this.
    wrong = header.replace("uint32_t chip_id;", "uint32_t swapped;").replace(
        "uint32_t gmem_bytes;", "uint32_t chip_id;").replace("uint32_t swapped;", "uint32_t gmem_bytes;")
    (out / "wrong.h").write_text(wrong)
    (out / "wrong.cpp").write_text(source.replace(ABI, "wrong.h"))
    run([*cmd, "wrong.cpp"], reject=b"offsetof(NativeAdrenoAbiDeviceInfo, chip_id)")
    return dict(records=n_structs, fields=(len(values) - n_scalars) // 2 - n_structs,
                transport_constants=len(fields), constants=n_scalars, assertions=len(values), arm64e_clang=True,
                same_size_swap_rejected=True, assertions_sha256=sha(static.encode()))
