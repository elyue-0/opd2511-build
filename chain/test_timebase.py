"""Replay two ArmVirt runs, then reject inconsistent copies with updated file hashes."""
import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

from verify_saved import verify
from chain.run import check, digest, timebase


def read(folder, name="result.json"):
    return json.loads((folder / name).read_bytes())


def alter(folder, case):
    report = read(folder)

    def save(name, data):
        (folder / name).write_bytes(data)
        report["files"][name] = digest(data)

    if case in ("mpidr", "frequency", "frozen"):
        data = bytearray((folder / "after.bin").read_bytes())
        index, value = {"mpidr": (16, 0x80000001), "frequency": (17, 24000000),
                        "frozen": (18, report["counter"]["before"])}[case]
        struct.pack_into("<Q", data, 0x480 + 8 * index, value)
        save("after.bin", data)
    elif case == "pstate":
        regs = read(folder, "_InitIOKit.json")
        regs["cpsr"] = hex(int(regs["cpsr"], 16) ^ 0x80)
        report["timer_samples"]["_InitIOKit"]["driver"]["irq_masked"] = False
        save("_InitIOKit.json", json.dumps(regs).encode())
    elif case == "watch":
        events = read(folder, "driver-watch.json")
        del events[-1]["armed"]["_StartIOKitMatching"]
        save("driver-watch.json", json.dumps(events).encode())
    elif case == "order":
        advance = report["advance"]
        stages = advance["stages"]
        stages.remove("_clock_init")
        stages.insert(stages.index("_InitIOKit"), "_clock_init")
        save("advance.json", json.dumps(advance).encode())
    elif case == "input":
        report["cntfrq_hz"] = 24000000
    elif case == "profile":
        report["timebase"] = "native19"
    elif case == "command":
        layout = read(folder, "layout.json")
        layout["command_line"] = layout["command_line"].replace("24000000", "19200000")
        save("layout.json", json.dumps(layout).encode())
    else:
        # Also change the human-readable summary, keeping it consistent with raw reads.
        stage = "_panic" if case in ("phase", "registered") else "_InitIOKit"
        name = stage + "-translations.json"
        trace = read(folder, name)
        row = report["timer_samples"][stage]
        if case == "reported":
            symbol, offset, fmt, value = "_gPEClockFrequencyInfo", 72, "<Q", 19200000
            row["reported_hz"] = value
        elif case == "ratio":
            symbol, offset, fmt, value = "_ml_timebase_scale_num", 0, "<I", 4
            row["scale"][0] = value
        elif case == "phase":
            symbol, offset, fmt, value = "_armcpu_irq_phase", 0, "<I", 123
            row["driver"]["irq_phase"] = value
        elif case == "registered":
            symbol, offset, fmt, value = "_armcpu_registered", 0, "<I", 1
            row["driver"]["registered"] = value
        elif case == "ready":
            symbol, offset, fmt, value = "_armcpu_gic_ready", 0, "<I", 1
            row["driver"]["gic_ready"] = value
        elif case == "irq":
            symbol, offset, fmt, value = "_armcpu_timer_interrupts", 0, "<Q", row["core0_irqs"] + 1
            row["timer_irqs"] = value
        else:
            raise ValueError(case)
        item = trace["reads"]["timer." + symbol]
        data = bytearray.fromhex(item["raw"])
        struct.pack_into(fmt, data, offset, value)
        item.update(raw=data.hex(), sha256=digest(data))
        save(name, json.dumps(trace).encode())
    (folder / "result.json").write_text(json.dumps(report))


def replay_baseline(folder, kernel, sha256):
    verify(folder, kernel, sha256)
    report = read(folder)
    check("driver-watch.json" in report["files"], "requires matching breakpoints")
    hits = [n for n in report["advance"]["stages"] if n in timebase.WATCH]
    # This paired regression describes the current fileset. A future run
    # that enters matching belongs in a new comparison, with its own record.
    check(hits == ["_ConfigureIOKit"], "different driver execution path")
    rows = report["timer_samples"]
    for name in timebase.STAGES:
        row = rows[name]
        initial = dict(registered=0, gic_ready=0, gic_stride=0, irq_phase=0,
                       irq_id=1023, irq_masked=name != "_panic")
        check(row.get("driver") == initial and row["timer_irqs"] == row["core0_irqs"] == 0,
              "different ArmCpu baseline at " + name)
    return report, hits


def controls(source, kernel, sha256):
    cases = {"mpidr": "unexpected guest CPU or counter",
             "frequency": "unexpected guest CPU or counter",
             "frozen": "unexpected guest CPU or counter",
             "input": "counter input mismatch",
             "profile": "GOP handoff drift",
             "command": "GOP handoff drift",
             "reported": "kernel clock drift at _InitIOKit",
             "ratio": "kernel clock drift at _InitIOKit",
             "pstate": "QMP PSTATE at _InitIOKit",
             "watch": "driver watch drift at _panic",
             "order": "clock stage order",
             "phase": "ArmCpu fields at _panic",
             "registered": "different ArmCpu baseline at _panic",
             "ready": "premature ArmCpu state at _InitIOKit",
             "irq": "timer counters at _InitIOKit"}
    for case, reason in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for path in source.iterdir():
                if path.is_file() and not path.is_symlink():
                    shutil.copyfile(path, folder / path.name)
            alter(folder, case)
            try:
                replay_baseline(folder, kernel, sha256)
            except ValueError as exc:
                if str(exc) != reason:
                    raise
                print("rejected", case, reason, file=sys.stderr, flush=True)
            else:
                raise ValueError("accepted clock drift " + case)
    return list(cases)


def platform_inputs(folder):
    # Structural prerequisites from ArmDTPlatform::configure and hasNVRAMProxy.
    # Inspect only lengths. No NVRAM contents are created, extracted or reported.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "board"))
    try:
        from audit import parse_adt
    finally:
        sys.path.pop(0)
    tree = parse_adt((folder / "qemu.adt").read_bytes())
    cpu = tree["/cpus/cpu0"]
    check(cpu["device_type"] == b"cpu\0" and cpu["reg"] == bytes(4) and
          cpu["timebase-frequency"] == struct.pack("<I", timebase.HARDWARE),
          "unexpected cpu0 input")
    missing = [s for s in ("/cpus", "/arm-io", "/defaults", "/options") if s not in tree]
    chosen = tree.get("/chosen", {})
    if len(chosen.get("nvram-bank-size", b"")) != 4:
        missing.append("/chosen/nvram-bank-size")
    if not chosen.get("nvram-proxy-data"):
        missing.append("/chosen/nvram-proxy-data")
    return dict(scope="static ADT prerequisites only", missing_or_invalid=missing)


def guest_inputs(folder):
    platform = read(folder, "platform.json")
    # The firmware DTB has its own fresh seed. The decoded platform must match.
    platform.pop("fdt_sha256")
    tree = (folder / "qemu.adt").read_bytes()
    seed = b"random-seed".ljust(32, b"\0") + struct.pack("<I", 256)
    check(tree.count(seed) == 1, "missing unique guest seed")
    left, _, right = tree.partition(seed)
    check(len(right) >= 256, "short guest seed")
    # The complete command has already been checked against the selected profile.
    boot = (folder / "boot_args.bin").read_bytes()
    return platform, left, right[256:], boot[:0x6c], boot[0x46c:]


def compare(args):
    data = json.loads(args.sample.read_bytes())
    check(data["physical_handoff"] == "HOLD" and data["ebs_verified"] is False,
          "expected a pre-paint sample only")
    witness = data["stage1"]
    results = {}
    baseline = None
    for profile, folder in zip(timebase.PROFILES, (args.native, args.scaled)):
        report, hits = replay_baseline(folder, args.kernel, args.sha256)
        check(report["timebase"] == profile, "unexpected profile order")
        clock = report["counter"]
        check(int(clock["mpidr"], 16) == witness["mpidr"] and clock["cntfrq_hz"] == witness["hz"],
              "CPU or counter differs from sample")
        identity = [report[key] for key in ("guest_ram_bytes", "firmware_sha256", "kernel_sha256",
                                            "fileset", "c_stages")]
        identity.append(guest_inputs(folder))
        if baseline is None:
            baseline = identity
        check(identity == baseline, "different guest configurations")
        advance = report["advance"]
        panic = {k: advance["panic"][k] for k in ("pc", "esr", "far", "text")}
        rows = report["timer_samples"]
        results[profile] = dict(uefi=clock, effective_hz=timebase.validate(profile, rows),
                                ratio=rows["_panic"]["scale"], panic=panic,
                                platform=platform_inputs(folder), watched=timebase.WATCH, observed=hits,
                                armcpu=[rows[k]["driver"] for k in timebase.STAGES],
                                timer_irqs=[rows[k]["timer_irqs"] for k in timebase.STAGES])
    check(results["native19"]["panic"] == results["scaled24"]["panic"], "different stop sites")
    return dict(scope="QEMU only, MPIDR and frequency compared with supplied metadata",
                kernel_sha256=args.sha256, physical_handoff="HOLD", same_stop=True,
                stages=timebase.STAGES, observations=results,
                rejected=controls(args.scaled, args.kernel, args.sha256))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("native", type=Path)
    p.add_argument("scaled", type=Path)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--sample", type=Path, required=True)
    with redirect_stdout(sys.stderr):
        result = compare(p.parse_args())
    print(json.dumps(result, indent=2))
