"""Host-only PE -> rtclock and timer deadline checks, including negative controls.

Run python3 -B offline/rtclock_probe.py --chain chain/test-ky8pc_wy
Optionally pass --sample ../m1-work/pre-sample/known.json for the decoded stage-1 check.
No guest, interrupt, hardware clock, or system register is accessed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "board"))
import adapter
import audit
from audit import require
from pe_probe import compile_pe

WS = audit.WORKSPACE
DERIVED = WS / "m1-work/check4"
SCRATCH = WS / "m1-work/rtclock-check"
M1 = {
    "osfmk/arm/rtclock.c": "ee244d13167783264460df675a42aee93ecd005804c12ce75e2f5455c98f85ec",
    "osfmk/arm/rtclock.h": "df78b4c8d7d61773e713f33545d77b5ee5cb3d90320a6a36f6957c6928cebab2",
    "osfmk/kern/clock.h": "a2657effae6e918f73f815d9c53e73054cd0a716a38a3ccd77b71050e957afe6",
    "pexpert/arm/pe_init.c": "adfdf3ede1b51363404f8aa801a59fe1e50066ab2f14b427c58e2e15eeb6a7ec",
}


def compile_clock(work):
    # audit.sources has checked the remaining files against board/sources.json.
    def lines(name, first, last):
        src = (DERIVED / "xnu" / name).read_bytes()
        if name in M1:
            require(hashlib.sha256(src).hexdigest() == M1[name], "source drift " + name)
        return f'#line {first} "{name}"\n' + "".join(src.decode().splitlines(True)[first-1:last])

    ml = "osfmk/arm64/machine_routines.c"
    rtc = "osfmk/arm/rtclock.c"
    (work / "counter.inc").write_text(
        lines(ml, 2698, 2698) + lines(ml, 2714, 2784) +
        lines("pexpert/arm/pe_identify_machine.c", 42, 75))
    (work / "rtc.inc").write_text(
        lines("osfmk/kern/clock.h", 51, 52) + lines("osfmk/arm/rtclock.h", 44, 45) +
        lines("pexpert/pexpert/pexpert.h", 225, 234) + lines("pexpert/arm/pe_init.c", 602, 623) +
        lines(rtc, 105, 142) + lines(rtc, 372, 406) + lines(rtc, 468, 501))
    exe = work / "clock"
    subprocess.run(["clang-22", "-std=gnu11", "-O2", "-Werror", "-fsanitize=undefined",
                    "-fno-sanitize-recover=all", "-I", work, HERE / "rtclock_host.c", "-o", exe],
                   check=True)
    return exe


def pe_reader(work):
    # The shared helper generates the pinned SecureDT and PE includes.
    compile_pe(DERIVED / "xnu/pexpert", work)
    source = work / "ratio.c"
    source.write_text("""#define main read_clocks
#include "pe_check.c"
#undef main
int main(int argc, char **argv) {
    int rc = read_clocks(argc, argv);
    if (!rc) printf("%lu %lu", gPEClockFrequencyInfo.bus_to_dec_rate_den,
                    gPEClockFrequencyInfo.dec_clock_rate_hz);
    return rc;
}
""")
    exe = work / "ratio"
    subprocess.run(["clang-22", "-std=gnu11", "-O1", "-Werror", "-I", work, "-I", audit.HERE,
                    "-fsanitize=integer-divide-by-zero", "-fno-sanitize-recover=all",
                    source, "-o", exe], check=True)
    return exe


def gic_check(work, mpidr, device, reference):
    # The caller has pinned ArmCpu.cpp via board/sources.json. Stop extraction
    # before the first WAKER write. No privileged instructions are compiled.
    src = (DERIVED / "ArmCpu/ArmCpu.cpp").read_text().splitlines(True)
    for name, lines in (("constants", [src[160], src[216]]), ("revision", src[579:582]),
                        ("selection", src[613:627])):
        (work / f"gic_{name}.inc").write_text("".join(lines))
    exe = work / "select"
    subprocess.run(["clang++-22", "-std=c++17", "-O2", "-Werror", "-I", work,
                    "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    HERE / "gicr_select.cpp", "-o", exe], check=True)
    gic = device["gic"]
    raw = subprocess.check_output([exe, str(mpidr), str(gic["stride"]), str(gic["reg"][1][1])])
    ppi, mask, count = map(int, raw.split())
    require(ppi == reference["virtual_intid"], "timer PPI differs from reference DT")
    return dict(scope="synthetic PIDR2/TYPER tests only", pidr2_required_revision=3,
                explicit_stride=gic["stride"], timer_intid=ppi, enable_mask=hex(mask),
                last_slot_test_probes=count, zero_typer_matches_affinity_zero=True,
                hardware_gicr_frame=None, irq_delivery_verified=False)


def compare(pe, exe, blob, physical, target):
    # First exercise SecureDT and the actual PE property reader. Then pass the
    # declared rate into the clock-only host, checking its scale against PE.
    cpus = [v for k, v in audit.parse_adt(blob).items() if k.startswith("/cpus/")
            and v.get("state") == b"running\0"]
    cpu, = cpus
    declared, = audit.unpack(cpu, "timebase-frequency", "I")
    values = subprocess.check_output([pe, str(target), str(len(blob))], input=blob, timeout=5)
    bus, core, effective, num, den, ratio, dec = map(int, values.split())
    require(dec == effective and ratio == bus // effective, "PE decrementer ratio")
    data = subprocess.check_output([exe, str(physical), str(declared), str(target)], timeout=15)
    keys = ("effective_hz scale_num scale_den nanoseconds_num nanoseconds_den usec_divisor "
            "last_usec invalid_usec_ticks backwards_steps ns_per_physical_second "
            "one_second_tval deadline_tests").split()
    stats = dict(zip(keys, map(int, data.split()), strict=True))
    require((effective, num, den) == tuple(stats[k] for k in keys[:3]), "PE/rtclock mismatch")
    return dict(counter_hz=physical, adt_hz=declared, requested_hz=target, bus_hz=bus, cpu_hz=core,
                bus_to_dec_rate_den=ratio, **stats)


def run(chain, sample, work):
    dt, board, _ = audit.sources(WS, DERIVED)
    device, *_ = audit.evidence(WS)
    _, reference = audit.reference(dt, board, work)
    hz = device["generic_timer"]["android_dt_hz"]
    mpidr, target = 0x80000000, reference["target_hz"]
    require(hz == 19200000 and target == 24000000, "unexpected platform or reference setting")
    origin = "Android DT frequency and MPIDR test vector"
    if sample:
        data = json.loads(sample.read_bytes())
        require(data["stage1"]["mpidr"] == mpidr and data["stage1"]["hz"] == hz and
                data["physical_handoff"] == "HOLD" and data["ebs_verified"] is False,
                "expected matching pre-paint input")
        origin = "operator stage-1 values matched, provenance not verified"
    pe = pe_reader(work)
    clock = compile_clock(work)

    def test(declared, override, bus=96000000):
        tree, _, _, _ = adapter.build(
            dt, chain, device["gic"], adapter.REFERENCE, single=True, mpidr=mpidr,
            clocks=adapter.Clocks(declared, bus, 384000000))
        return compare(pe, clock, tree, hz, override)

    native = test(hz, 0)
    scaled = test(hz, target)
    mislabeled = test(target, target)
    low_bus = test(hz, target, hz)
    layout = json.loads((chain / "layout.json").read_bytes())
    require(layout["cntfrq"] == 62500000, "unexpected ArmVirt counter input")
    qemu = compare(pe, clock, (chain / "qemu.adt").read_bytes(), layout["cntfrq"], 0)
    gic = gic_check(work, mpidr, device, reference)
    require(native["usec_divisor"] == 19 and native["last_usec"] == 1010526 and
            native["invalid_usec_ticks"] == 200000 and native["backwards_steps"] == 1,
            "native fractional MHz regression changed")
    require((scaled["scale_num"], scaled["scale_den"]) == (5, 4) and
            (scaled["nanoseconds_num"], scaled["nanoseconds_den"]) == (125, 3) and
            scaled["one_second_tval"] == hz and scaled["ns_per_physical_second"] == 1000000000 and
            scaled["last_usec"] == 999999 and not (scaled["invalid_usec_ticks"] or scaled["backwards_steps"]),
            "24 MHz conversion or deadline drift")
    require(mislabeled["one_second_tval"] == target and
            mislabeled["ns_per_physical_second"] == 800000000, "mislabeled ADT negative control")
    require(not low_bus["bus_to_dec_rate_den"], "expected PE ratio truncation")
    require(qemu["adt_hz"] == 62500000 and qemu["backwards_steps"] == 1 and
            qemu["invalid_usec_ticks"] == 500000, "ArmVirt rate control")
    return dict(scope="host arithmetic only, synthetic bus/CPU controls except ArmVirt ADT",
                physical_handoff="HOLD", gic=gic, origin=origin, mpidr=hex(mpidr), native=native, scaled=scaled,
                mislabeled_control=mislabeled, low_bus_control=low_bus, armvirt_control=qemu)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path, required=True)
    parser.add_argument("--sample", type=Path)
    opt = parser.parse_args()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(SCRATCH)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        print(json.dumps(run(opt.chain, opt.sample, Path(tmp)), indent=2))
