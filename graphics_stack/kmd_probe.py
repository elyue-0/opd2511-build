"""Compile an isolated KMD source overlay. No register accesses or kernel linking."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "peripheral_contracts"))
from check import arguments, run
from inputs import check, load, stage, sha
from symbols import check_tables, examine


def overlay(text):
    replacements = (
        ("    GpuClientVaStart, 0x60000000ull,", "    GpuClientVaStart, 0,"),
        ("    0x44050a31u, 18u << 20,", "    0, 18u << 20,"),
        ("    grd(nullptr, IGM_WIN_CXMISC, A840_CX_MISC_SLICE_ENABLE_FINAL * 4, &m.slices);",
         "    if (grd(nullptr, IGM_WIN_CXMISC, A840_CX_MISC_SLICE_ENABLE_FINAL * 4, &m.slices))\n"
         "        ++m.io_errors;"),
        ("    if (!gM7.ran || gM7.io_errors || !gSmmu.va) return false;",
         "    if (!gM7.ran || gM7.io_errors || !gSmmu.va) return false;\n"
         "    if (!gM7.checked || gM7.matched != gM7.checked) return false;\n"
         "    gDeviceInfo.chip_id = opd2511_slice_id(0x44050a01u, gM7.slices, gM7.io_errors == 0);\n"
         "    if (!gDeviceInfo.chip_id) return false;"),
        ("    const unsigned slices = uint32_t(__builtin_popcount(gM7.slices & 0xffu));\n"
         "    gDeviceInfo.chip_id = slices ? (0x44050a01u | (slices << 4)) : 0x44050a31u;",
         "    if (!gDeviceInfo.chip_id) { m.publish = kIOReturnUnsupported; return; }"),
        ("""    m.output_bits = p.ctx.output_bits ? p.ctx.output_bits : 36;
    gDeviceInfo.va_start = GpuClientVaStart;
    gDeviceInfo.va_size = (m.input_bits > 32 && m.input_bits <= 48)
        ? ((UINT64_C(1) << m.input_bits) - GpuClientVaStart)
        : 0x60000000ull;""",
         """    m.output_bits = p.ctx.output_bits;
    if (!opd2511_aperture(p.ctx.id2, m.input_bits, m.output_bits)) {
        m.publish = kIOReturnUnsupported;
        return;
    }
    gDeviceInfo.va_start = GpuClientVaStart;
    gDeviceInfo.va_size = (UINT64_C(1) << m.input_bits) - GpuClientVaStart;"""),
    )
    for old, new in replacements:
        check(text.count(old) == 1, "pinned slice selection")
        text = text.replace(old, new)
    return '#include "slice_id.hpp"\n' + text


def context(out, flags, env, firmware):
    src = out / "adreno840/NativeAdrenoGpuContext.cpp"
    obj = out / "NativeAdrenoGpuContext.o"
    before = src.read_text()
    anchor = "        input_bits_=NativeAdrenoSmmuInputBits(report->id2);"
    check(before.count(anchor) == 1, "context ID2")
    guard = """
        if (!opd2511_aperture(report->id2, input_bits_, report->output_bits))
            status = kIOReturnUnsupported;"""
    src.write_text('#include "slice_id.hpp"\n' + before.replace(anchor, anchor + guard))
    warnings = run([*flags, "-c", src, "-o", obj], out / "context.log", env)
    syms, arrays = examine(obj.read_bytes())
    signature = {k: sorted(syms[k]) for k in ("imports", "weak_imports", "defs", "weak_defs")}
    # Original local B31 object 3ec72189f79292f04a9ddfc960be97a4019ce2811e4143742a653e3da0f4d516.
    check(sha(json.dumps(signature, sort_keys=True).encode())
          == "9a281b421d38f428a7aebb813cef7d28335eeb1dc95c838dcbc1c14c89d33932", "context symbols")
    tables = check_tables(arrays, firmware)
    return dict(source=sha(before.encode()), overlay=sha(src.read_bytes()), warnings=warnings,
                object=sha(obj.read_bytes()), checked_slots=len(tables["bases"]),
                unchanged_symbol_names_and_binding=True)


def build(out, sources, evidence):
    out.mkdir()
    pins, apple, macros, firmware = load(evidence)
    stage(out, sources, pins)
    entry = "adreno840/IcelandGpuPower.cpp"
    src = out / entry
    before = src.read_bytes()
    check(sha(before) == apple[entry]["source_sha256"], "original KMD source")
    hdr = out / "adreno840/slice_id.hpp"
    hdr.write_bytes(Path(__file__).with_name(hdr.name).read_bytes())
    src.write_text(overlay(before.decode()))
    obj = out / "IcelandGpuPower.o"
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(out), "HOME": str(out)}
    flags = arguments(out, macros["adreno840"], True)
    warnings = run([*flags, "-c", src, "-o", obj], out / "object.log", env)
    symbols = examine(obj.read_bytes())[0]
    for key, field in [("imports", "imports"), ("exports", "defs")]:
        check(set(apple[entry][key]) == symbols[field], "KMD " + key)
    mismatch = sorted(k for k, row in firmware.items() if not row["same"])
    check(mismatch == ["gen80200_gmu.bin", "gen80200_zap.mbn"], "firmware screening")
    return dict(context=context(out, flags, env, firmware), source=sha(before),
                overlay=sha(src.read_bytes()), policy=sha(hdr.read_bytes()),
                object=sha(obj.read_bytes()), warnings=warnings, target="arm64e-apple-ios27.0",
                unchanged_symbol_names=True, firmware_mismatches=mismatch, linked=False)


if __name__ == "__main__":
    print(json.dumps(build(*(Path(s).resolve() for s in sys.argv[1:]))))
