"""Separate PE_init_platform SIMD alignment from later ADT property-reader checks."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from board_timing import user_tcg
from board_timing.check import audit, mem, need
from board_timing.isolated import LOAD, STACK, guest, inspect
from platform_irq import deadline, idle

# The linked common_start constructs SCTLR_EL1_DEFAULT in x0, synchronizes it,
# checks the constant in x1 and writes CPACR_EL1. These are inspection bytes.
COMMON = struct.pack("<14I", 0xf2e00000, 0xf2c00000, 0xf2bf8a80, 0xf28f27a0,
                     0xd5181000, 0xd5033fdf, 0xf2e00001, 0xf2c00001, 0xf2bf8a81,
                     0xf28f27a1, 0xeb01001f, 0x54000001, 0xd2a00600, 0xd5181040)
LOAD_Q, STORE_Q = 0x3cc38260, 0x3d800500
FPEN, SCTLR = 0x300000, 0xfc54793d


def build(work):
    subprocess.run(["clang-22", "-target", "arm64e-apple-macos13", "-c",
                    Path(__file__).with_suffix(".S"), "-o", work / "pe.o"], check=True, timeout=20)
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(LOAD), "-e", "_entry", "pe.o", "-o", "pe.macho"],
                   cwd=work, check=True, timeout=20)
    image, segs, listing = inspect(work, "pe")
    syms = {name: int(pos, 16) for pos, _, name in (line.split() for line in listing.splitlines())}
    lo, hi = segs[b"__TEXT"]
    need(lo <= syms["_entry"] == syms["_returned"] - 36 < hi - 36, "caller symbols")
    return syms, sha256(image).hexdigest()


def archive(mode):
    name, digest = user_tcg.CONTROLS[mode]
    folder = audit.WORKSPACE / "build-ci/chain" / name
    record = json.loads(mem.sealed(folder / "result.json", digest))

    def saved(stage):
        filename = stage + ".json"
        obj = json.loads(mem.sealed(folder / filename, record["files"][filename]))
        need(int(obj["SCTLR"], 16) == SCTLR and not int(obj["ESR_EL1"], 16), "archived CPU state")
        return obj

    pe, secure, identify = (saved(k) for k in ("PE_init_platform", "SecureDTInit", "pe_identify_machine"))
    args = int(pe["x1"], 16)
    need(int(pe["x0"], 16) == 0 and int(identify["x0"], 16) == args and args % 16 == 0 and
         int(secure["x1"], 16) == len(user_tcg.control(mode)), "archived PE argument")
    return dict(stage=name, sctlr=hex(SCTLR), alignment_check=bool(SCTLR & 2), pe_argument=hex(args),
                boot_args_pa=record["args_pa"], adt_sha256=record["adt_va_sha256"])


def trial(work, syms, kernel, raw, mode, *, strict=False, skew=0, simd=True):
    blob = deadline.arguments(work, mode)
    block = bytearray((work / "args.bin").read_bytes())
    # Move only the argument copy. Keep the ADT at the same aligned address.
    if skew:
        block[skew:skew + 0x480] = block[:0x480]
        (work / "args.bin").write_bytes(block)
    params = deadline.ARGS + skew
    pe = kernel["_PE_init_platform"]
    with guest(work, "pe", files=(("m1.bin", deadline.BASE), ("args.bin", deadline.ARGS))) as g:
        need(g.read("SCTLR") & 3 == 0 and g.read("CPACR") & FPEN == 0, "unexpected reset")
        for reg, val in (("x0", 0), ("x1", params), ("x3", pe), ("x4", 2 if strict else 0),
                         ("x5", FPEN if simd else 0), ("sp", STACK), ("pc", syms["_entry"])):
            g.write64(reg, val)
        g.until(pe)
        need(g.read("SCTLR") & 3 == (2 if strict else 0) and
             g.read("CPACR") & FPEN == (FPEN if simd else 0), "test CPU state")
        g.compare(deadline.BASE, raw)
        g.compare(deadline.ARGS, block)
        need(g.request(f"Z1,{kernel['_panic']:x},4") == "OK", "panic guard")
        g.until(pe + 0x88)
        need(g.read("x19") == params and g.read("x8") == kernel["_PE_state"], "PE field pointers")
        if not strict and simd:
            g.until(kernel["_SecureDTInit"])
            need(g.read("x0") == deadline.ARGS + 4096 and g.read("x1") == len(blob), "ADT input")
            g.until(kernel["_pe_identify_machine"])
            g.until(syms["_returned"])
            need(g.read("sp") == STACK and not g.read("ESR_EL1"), "PE did not return normally")
            return dict(status="returned", esr=0)
        if skew:
            g.until(pe + 0x8c)
        g.step()
        expected = (0x96000061 if skew else 0x96000021) if simd else 0x1fe00000
        offset = 0x8c if skew else 0x88
        need(g.read("pc") == 0x200 and g.read("ELR_EL1") == pe + offset and
             g.read("ESR_EL1") == expected, "PE fault site")
        row = dict(status="expected fault before SecureDTInit", esr=hex(expected), pe_offset=hex(offset),
                   insn=hex(STORE_Q if skew else LOAD_Q))
        if simd:
            far = kernel["_PE_state"] + 0x10 if skew else params + 0x38
            need(g.read("FAR_EL1") == far and far % 16 == 8, "faulting address")
            row["far"] = hex(far)
        return row


def run():
    archived = {mode: archive(mode) for mode in user_tcg.CONTROLS}
    outputs = []
    with TemporaryDirectory(prefix="opd-pe-align-") as temp:
        work = Path(temp)
        syms, caller = build(work)
        for path, digest in idle.IMAGES:
            kernel, raw, _ = deadline.stage(work, path, digest, functions=("common_start", "arm_init_tramp"),
                                             constants=("_PE_state", "_const_boot_args"))
            start, end, pe = (kernel[k] - deadline.BASE for k in ("common_start", "arm_init_tramp",
                                                                 "_PE_init_platform"))
            code = raw[start:end]
            need(code.count(COMMON) == 1 and kernel["_const_boot_args"] % 16 == 0 and
                 kernel["_PE_state"] % 16 == 8 and
                 struct.unpack_from("<2I", raw, pe + 0x88) == (LOAD_Q, STORE_Q), "linked M1 layout")
            rows = {}
            for mode in archived:
                rows[mode] = {case: trial(work, syms, kernel, raw, mode, **settings) for case, settings in (
                    ("simd", {}), ("strict", dict(strict=True)), ("strict_args_plus_8", dict(strict=True, skew=8)),
                    ("no_simd", dict(simd=False)))}
            outputs.append(dict(kernel_sha256=digest, common_start_offset=hex(code.index(COMMON)), rows=rows))
    return dict(caller_sha256=caller, archived=archived, images=outputs, physical_handoff="HOLD",
                scope="M1 PE first pass only, synthetic argument copy and MMU-off TCG. Strict alignment and "
                      "unavailable SIMD are negative controls. No change to startup settings or tablet.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
