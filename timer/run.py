"""Local QEMU virt only. EL1 CNTV / GICv3 PPI 27 delivery, no OS or firmware."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "m1-work" / "virt-timer"
BASE = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
        "-cpu", "max,lpa2=off,cntfrq=19200000", "-smp", "1", "-m", "128M",
        "-icount", "shift=0,align=off,sleep=on", "-nic", "none", "-nodefaults",
        "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot"]
CMD = BASE + ["-kernel", "../irq.elf", "-d", "int,trace:arm_gt_cval_write,trace:gicv3_redist_set_irq",
              "-D", "irq.log", "-qmp", "stdio", "-S"]
BIT = 1 << 27
GATES = {
    # DAIF, CNTV_CTL, ISENABLER0, ISPENDR0, ICC_HPPIR1_EL1
    "daif_i": (0x3c0, 5, BIT, BIT, 27),
    "gic_disabled": (0x340, 5, 0, BIT, 1023),
    "timer_imask": (0x340, 7, BIT, 0, 1023),
    "open": (0x340, 1, BIT, 0, 1023),
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def tool(path, *args):
    return subprocess.check_output(args, cwd=path, timeout=15, text=True,
                                   env=dict(os.environ, TMPDIR=str(path))).strip()


def virtual_board(path):
    strings = tool(path, "fdtget", "-t", "s", "virt.dtb", "/", "compatible",
                   "/intc@8000000", "compatible", "/timer", "compatible")
    check(strings.splitlines() == ["linux,dummy-virt", "arm,gic-v3", "arm,armv8-timer arm,armv7-timer"],
          "unexpected QEMU platform")
    gic = "/intc@8000000"
    regs = tool(path, "fdtget", "-t", "x", "virt.dtb", gic, "reg", "/timer", "interrupts",
                "/memory@40000000", "reg", "/cpus/cpu@0", "reg", gic, "phandle",
                "/", "interrupt-parent", gic, "#interrupt-cells")
    windows, irqs, ram, cpu, handle, parent, cells = [
        [int(v, 16) for v in line.split()] for line in regs.splitlines()]
    check(ram == [0, 0x40000000, 0, 0x8000000] and cpu == [0], "unexpected virt RAM or CPU")
    check(windows == [0, 0x8000000, 0, 0x10000, 0, 0x80a0000, 0, 0xf60000], "GIC windows")
    check(handle == parent and cells == [3] and irqs[6:9] == [1, 11, 4], "PPI 11 + 16 != 27")
    return windows[1], windows[5]


def symbols(path):
    return {name: int(addr, 16) for addr, _, name in
            (line.split() for line in tool(path, "llvm-nm-22", "irq.elf").splitlines())}


def capture(path, syms):
    path.mkdir()
    with (path / "stderr.log").open("w") as err, subprocess.Popen(
            CMD, cwd=path, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err) as vm:
        def call(name, **args):
            vm.stdin.write(json.dumps({"execute": name, "arguments": args}) + "\n")
            vm.stdin.flush()
            while True:
                msg = json.loads(vm.stdout.readline())
                if "event" not in msg:
                    check("return" in msg, str(msg))
                    return msg["return"]

        watchdog = threading.Timer(12, vm.kill)
        watchdog.start()
        try:
            greeting = json.loads(vm.stdout.readline())["QMP"]
            call("qmp_capabilities")
            meta = {"cmd": CMD, "qemu": greeting["version"], "block": call("query-block"),
                    "kvm": call("query-kvm"), "cpus": call("query-cpus-fast"),
                    "initial": call("query-replay")}
            check(meta["block"] == [] and not meta["kvm"]["enabled"], "unexpected backend")
            for _ in range(15):
                call("cont")
                time.sleep(0.1)
                call("stop")
                regs = call("human-monitor-command", **{"command-line": "info registers"})
                if reg(regs, "PC") == syms["parked"]:
                    break
            meta.update(final=call("query-replay"), status=call("query-status"))
            (path / "qmp.json").write_text(json.dumps(meta, indent=2) + "\n")
            (path / "registers.txt").write_text(regs)
            call("pmemsave", val=syms["result"], size=896, filename=str(path / "snap.bin"))
            call("quit")
            check(vm.wait(timeout=3) == 0, "QEMU exited with error")
        finally:
            watchdog.cancel()
            if vm.poll() is None:
                vm.kill()


def reg(regs, name):
    return int(re.search(r"\b" + name + r"=([a-fA-F0-9]+)", regs)[1], 16)


def verify(syms, raw, trace, regs, meta):
    check(meta["cmd"] == CMD and not meta["kvm"]["enabled"] and meta["block"] == [], "VM profile")
    check([(c["target"], c["cpu-index"]) for c in meta["cpus"]] == [("aarch64", 0)], "CPU profile")
    check(meta["status"]["status"] == "paused" and reg(regs, "PC") == syms["parked"] and
          reg(regs, "X19") == syms["result"] and reg(regs, "X24") == reg(regs, "X28") == 4 and
          reg(regs, "PSTATE") & 0x3cf == 0x3c5, "QMP final registers")
    d = struct.unpack("<112Q", raw)
    check(d[:5] == (4, 4, 0xf0510, 0x80000000, 19200000), "guest status / CPU / CNTFRQ")
    check(d[5] >> 4 & 15 == 3 and d[6] >> 32 == 0 and d[6] & 16 and
          d[7] & 0x12 == 0x12 and d[8] & 1 and d[9] == 1 and d[10] > 0x60, "GIC configuration")
    check(d[11:16] == (4, 0, 0, 0, syms["vectors"]), "IRQ count / guest fault / VBAR")
    lines = [s for s in trace.splitlines() if not s.startswith("...with ESR ")]
    expected, phases, prior = [], {}, 0
    for i, (name, controls) in enumerate(GATES.items()):
        r = d[16 + 24*i : 40 + 24*i]
        mode, arm, deadline, pre = r[:4]
        release, irq, elr, ret, rate = r[10], r[11], r[17], r[21], r[23]
        check(mode == r[9] == i and r[22] == i + 1 and r[4:9] == controls, name + " gate/count")
        check(deadline == arm + 19200 and prior + rate <= arm <= pre <= release <= irq <= ret and
              0 <= irq - max(release, deadline) <= 8, name + " counter order")
        check(0 <= pre - deadline - 3840 <= 8 if i < 3 else release < deadline, name + " mask window")
        check(r[12:16] == (27, BIT, deadline, 5) and r[16] & 0x3cf == 0x345 and
              syms["wait_start"] <= elr < syms["wait_end"] and r[18:21] == (0x3c0, 0, 0),
              name + " IAR / active / timer / return")
        expected.extend([
            f"arm_gt_cval_write gt_cval_write: timer 1 value {deadline:#x}",
            "gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1",
            "Taking exception 5 [IRQ] on CPU 0", "...from EL1 to EL1", f"...with ELR {elr:#x}",
            f"...to EL1 PC {syms['vectors']+0x280:#x} PSTATE 0x3c5",
            "gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 0",
            f"Exception return from AArch64 EL1 to AArch64 EL1 PC {elr:#x}"])
        phases[name] = dict(arm=arm, deadline=deadline, pre=pre, release=release, irq=irq,
                            elr=hex(elr), intid=r[12], after_eret=ret, ticks_per_loop=rate)
        prior = ret
    check(lines == expected, "QEMU timer / GIC / exception trace mismatch")

    # Two disjoint models. Four fixed 1M-insn loops, 4 deadlines and 3 delayed releases.
    # Allow <=1024 extra instructions for setup, captures, handler and loop boundaries.
    count = meta["final"]["icount"]
    check(meta["initial"]["icount"] == 0, "unexpected initial icount")
    rates = [p["ticks_per_loop"] for p in phases.values()]
    for model, ns in [("nominal", 1e9 / d[4]), ("integer_52ns", 52)]:
        if all(abs(t - 1e6/ns) <= 2 for t in rates) and abs(count - 4e6 - 88320*ns) <= 1024:
            return dict(cntfrq_hz=d[4], irq_count=d[11], icount=count, rate_model=model,
                        nominal_rate_consistent=model == "nominal", phases=phases)
    raise ValueError(f"CNTVCT vs icount mismatch {rates}, {count}")


def evidence(path, n):
    p = path / f"trial{n}"
    return (symbols(path), (p / "snap.bin").read_bytes(), (p / "irq.log").read_text(),
            (p / "registers.txt").read_text(), json.loads((p / "qmp.json").read_text()))


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        path = args.replay.resolve()
        check(path.parent == OUT.resolve(), "expected a local virt-timer result")
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        path = Path(tempfile.mkdtemp(dir=OUT, prefix="run-"))
        print(path, flush=True)
        tool(path, *BASE[:2], BASE[2] + ",dumpdtb=virt.dtb", *BASE[3:])
    dist, redist = virtual_board(path)
    if not args.replay:
        tool(path, "clang-22", "--target=aarch64-none-elf", "-ffreestanding",
             f"-DVIRT_DIST={dist:#x}", f"-DVIRT_REDIST={redist:#x}", "-c", HERE / "irq.S", "-o", "irq.o")
        tool(path, "ld.lld-22", "-T", HERE / "virt.ld", "irq.o", "-o", "irq.elf")
        for n in (1, 2):
            capture(path / f"trial{n}", symbols(path))
    trials = [verify(*evidence(path, n)) for n in (1, 2)]
    check(trials[0]["rate_model"] == trials[1]["rate_model"], "inconsistent rates")
    result = dict(scope="qemu-virt-only-no-kernel", trials=trials,
                  sources={name: digest(HERE / name) for name in ("irq.S", "virt.ld", "run.py")},
                  artifacts={str(p.relative_to(path)): digest(p) for p in sorted(path.rglob("*"))
                             if p.is_file() and p.name != "result.json"})
    saved = path / "result.json"
    if args.replay:
        check(result == json.loads(saved.read_text()), "saved results or files changed")
    else:
        saved.write_text(json.dumps(result, indent=2) + "\n")
    for trial in trials:
        print({k: v for k, v in trial.items() if k != "phases"})


if __name__ == "__main__":
    main()
