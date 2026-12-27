"""Run only the extracted startup fixture in diskless AArch64 TCG.

The pixel plane is ordinary test RAM. No firmware, scanout, full kernel, ADT,
physical device or user disk participates. The two initial register writes
supply x0 and the cold PC before any emulation. Subsequent checks read back
guest RAM and registers at hardware breakpoints.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from entry_telemetry import tcg
from entry_telemetry.tcg import FRAME, OFFSET, ROOT, STRIDE, TAG, WORK, check, probe
from m1 import diagnostic

SLICE = ROOT / "entry/slice"
SOURCE = "45de0203db2d11a16e22e0a788b1ce22effdfe020eca1dfdd66d925ddee2c06c"
ASSYM = "5615b7d124e96ca019e7aa59428eef4d6eee156f9099ec4f38931210acec158d"
# Fixture-only binaries have seven different PC-relative operands compared with
# the full kernel. Pin the synthetic executable separately, including symbols,
# and never pass it to the standalone kernel verifier as a historical kernel.
OLD_SLICE = "e6daa8a4c4f2c48edfb2021099bc87af2a3b7042cb3763174809c3e482b8495b"
LOCKED_SLICE = "883c749bd0aad5878033110b94c5d45130e2ae36f5b1b39ce4ee21730a342c22"
LABEL = 0x51234567
BANNER = dict(scope="Extracted startup fixture and synthetic RAM pixels on ArmVirt TCG only",
              synthetic_fixture=True, firmware_used=False, scanout_observed=False,
              full_kernel_executed=False, boot_demonstrated=False, physical_handoff="HOLD")


def build(xnu, out):
    check(probe.digest((SLICE/"startup.S").read_bytes()) == SOURCE, "startup fixture changed")
    check(probe.digest((SLICE/"assym.s").read_bytes()) == ASSYM, "assym fixture changed")
    check(probe.digest((xnu/"osfmk/arm64/start.s").read_bytes()) == probe.START_HASH, "source startup")
    src = out / "startup.S"
    src.write_text(diagnostic.instrument(diagnostic.cold_probe((SLICE/"startup.S").read_text())))
    obj, image = out/"startup.o", out/"startup.macho"
    compile_cmd = ["clang-22", "--target=arm64e-apple-ios27.0", "-DKERNEL=1", "-DKERNEL_PRIVATE=1",
                   "-DXNU_KERNEL_PRIVATE=1", "-D__arm64__=1", "-DASSEMBLER", "-D__ASSEMBLER__",
                   "-DARM64_BOARD_CONFIG_BCM2837", "-ffreestanding", "-Werror", "-c",
                   "-I", str(SLICE), "-I", str(xnu/"osfmk"), "-I", str(xnu/"pexpert"),
                   "-I", str(xnu/"EXTERNAL_HEADERS"), str(src), "-o", str(obj)]
    link_cmd = ["ld64.lld-22", "-arch", "arm64e", "-platform_version", "ios", "27.0", "27.0",
                "-e", "__start", "-o", str(image), str(obj)]
    probe.emit(out/"build.json", [compile_cmd, link_cmd])
    for cmd in (compile_cmd, link_cmd):
        subprocess.run(cmd, check=True, cwd=out)
    (out/"symbols.txt").write_text(subprocess.check_output(["llvm-nm-22", "-n", image], text=True))


def load(out, *, replay=False):
    image = out/"startup.macho"
    blob = image.read_bytes()
    h = probe.digest(blob)
    old = replay and h == OLD_SLICE
    check(old or h == LOCKED_SLICE, "unrecognized startup fixture")
    lines = subprocess.check_output(["llvm-nm-22", "-n", image], text=True)
    check(lines == (out/"symbols.txt").read_text(), "saved fixture symbols changed")
    syms = {name: int(value,16) for value, _, name in (s.split() for s in lines.splitlines())}
    base = syms["__mh_execute_header"]
    symbols = {"__start": 0x4000, "_start_first_cpu": 0x4004, "_opd_bootstrap_log": 0x423c,
               "_opd_bootstrap_park": 0x4698, "_opd_bootstrap_reject": 0x46a0,
               "_bootstrap_pagetables": 0x9000}
    check(all(syms[name] == base+off for name, off in symbols.items()), "Mach-O symbol disagreement")
    meta = probe.fixture_info(image)
    pa, args, buf = probe.load_image(blob, meta, None, True, False)
    def addr(name):
        return pa + syms[name] - syms["__mh_execute_header"]
    regions = dict(pa=pa, args=args, entry=addr("__start"), log=addr("_opd_bootstrap_log"),
                   park=addr("_opd_bootstrap_park"), reject=addr("_opd_bootstrap_reject"),
                   root=addr("_bootstrap_pagetables"))
    check(args >= regions["root"] + 34*4096 and args + 16384 == pa + len(buf),
          "fixture record outside owned range")
    a, b = regions["log"]-pa, regions["reject"]+8-pa
    check(buf[a-4:a] == bytes.fromhex("9f3b03d5"), "missing DSB ISH")
    check(b-a == diagnostic.LOG_SIZE and probe.digest(buf[a:b]) == diagnostic.TEXT_SHA, "logger image drift")
    regions["sampled"] = tcg.sampled_pc(buf, a, b, pa)
    text = (SLICE/"startup.S").read_text()
    check(probe.digest(text.encode()) == SOURCE, "startup source drift")
    expected = diagnostic.instrument(text if old else diagnostic.cold_probe(text))
    check(expected == (out/"startup.S").read_text(),
          "instrumented assembly changed")
    return regions, buf


def inputs(regions, buf, plane, label=LABEL):
    return tcg.inputs(regions, buf, plane, label, canary=True)


def cases(r, buf):
    for name, base in (("lower", FRAME), ("upper", FRAME+0x10000)):
        yield name, base, *inputs(r, buf, base), True
    off = r["args"] - r["pa"]
    for name, offset in (("revision", 0), ("top", 32), ("boot_flags", 0x470),
                         ("magic", TAG), ("magic_inv", TAG+4), ("tag_inv", TAG+12),
                         ("plane", TAG+16), ("stride", TAG+24), ("root", TAG+32),
                         ("args", TAG+40), ("base", TAG+48), ("log_pc", TAG+56)):
        image, surface = inputs(r, buf, FRAME)
        image[off+offset] ^= 1
        yield name, FRAME, image, surface, False
    for name, label in (("board_tag", 0xb1234567), ("empty_tag", 0x50000000),
                        ("old_tag", 0xd1234567)):
        yield name, FRAME, *inputs(r, buf, FRAME, label), False
    for name, delta in (("tl", 0), ("tr", 380), ("bl", 95*STRIDE), ("br", 95*STRIDE+380)):
        image, surface = inputs(r, buf, FRAME)
        surface[OFFSET+delta] ^= 1
        yield name, FRAME, image, surface, False


def summary(out, *, replay=False):
    r, buf = load(out, replay=replay)
    observations = {}
    for name, plane, image, surface, success in cases(r, buf):
        if replay:
            evidence = tcg.verify_case(out/name, r, plane, image, surface, success, label=LABEL)
        else:
            evidence = tcg.run(out/name, r, plane, image, surface, success, label=LABEL,
                               dram_size=probe.LOW_DRAM)
        observations[name] = evidence
        print(name, evidence["terminal_status"], evidence["terminal"], flush=True)
    check(len({v["table_sha256"] for v in observations.values()}) == 1, "unexpected table drift")
    check(observations["lower"]["observation"] == observations["upper"]["observation"],
          "different results for the two declared plane bases")
    hashes = {str(p.relative_to(out)): probe.digest(p.read_bytes()) for p in sorted(out.glob("**/*"))
              if p.is_file() and p != out/"result.json"}
    return BANNER | dict(status="TCG_STARTUP_SLICE_ONLY", addresses=r, cases=observations,
                         logger_sha256=diagnostic.TEXT_SHA, source_sha256=diagnostic.LOG_SHA,
                         slice_sha256=SOURCE, files=hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--xnu", type=Path, default=WORK/"check4/xnu")
    source.add_argument("--replay", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.replay:
        out = args.replay.resolve()
        check(out.parent == WORK and out.name.startswith("optics-entry-"), "expected local fixture")
        raw = (out/"result.json").read_bytes()
        check(probe.digest(raw) == args.sha256, "fixture receipt hash")
        expected = json.loads(raw)
        for name, h in expected["files"].items():
            p = (out/name).resolve()
            check(p.is_relative_to(out) and probe.digest(p.read_bytes()) == h, "changed fixture input")
        check(summary(out, replay=True) == expected, "fixture replay mismatch")
        print("Saved startup slice matched")
        return
    check(not args.sha256, "--sha256 accompanies --replay")
    out = Path(tempfile.mkdtemp(prefix="optics-entry-", dir=WORK))
    print(out, flush=True)
    build(args.xnu.resolve(), out)
    (out/"qemu.txt").write_bytes(subprocess.check_output(["qemu-system-aarch64", "--version"]))
    probe.emit(out/"result.json", summary(out))
    print("Saved", out, probe.digest((out/"result.json").read_bytes()))


if __name__ == "__main__":
    main()
