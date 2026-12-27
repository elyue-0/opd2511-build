"""Build and step our own 64 MiB diskless EL0 unit test. No macOS inputs."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from handoff.guest_rsp import RSP
from handoff.observe import QMP
from . import el0

ARGS = (0x123445678bf0, 0x4008c000, "925b41a221a6242293b61b8fb1a75e9597f9b3a9d2623b86b008575fa69c9d51",
        0x44000000)


def experiment(tmp):
    source = Path(__file__).with_name("smoke.S").resolve()
    subprocess.run(["aarch64-linux-gnu-as", source, "-o", "test.o"], cwd=tmp, check=True, timeout=10)
    subprocess.run(["aarch64-linux-gnu-ld", "-Ttext", "0x40080000", "test.o", "-o", "test.elf"],
                   cwd=tmp, check=True, timeout=10)
    cmd = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
           "-cpu", "max,lpa2=off", "-m", "64", "-smp", "1", "-nodefaults", "-display", "none",
           "-monitor", "none", "-nic", "none", "-serial", "none", "-no-reboot", "-S",
           "-kernel", "test.elf", "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off"]
    process = subprocess.Popen(cmd, cwd=tmp)
    try:
        with socket.socket(socket.AF_UNIX) as gdb, socket.socket(socket.AF_UNIX) as mon:
            for _ in range(200):
                el0.require(process.poll() is None, "QEMU startup failed")
                if all((tmp / name).exists() for name in ("g", "q")):
                    break
                time.sleep(0.01)
            gdb.settimeout(5)
            mon.settimeout(5)
            gdb.connect(str(tmp / "g"))
            mon.connect(str(tmp / "q"))
            g, q = RSP(gdb), QMP(mon)

            def phys(addr, n):
                el0.require(el0.RAM <= addr <= ARGS[-1] - n and n in (8, el0.N), "RAM range")
                out = tmp / "snap"
                q.call("pmemsave", val=addr, size=n, filename=str(out))
                data = out.read_bytes()
                out.unlink()
                return data

            try:
                g.until(ARGS[0])
                row = el0.capture(g, q, phys, *ARGS)
                el0.require(row["pa"] == 0x40081bf0 and row["after"]["x0"] == 0x123445679fe0,
                            "unexpected fixture address")
                q.call("quit")
                process.wait(3)
                return row
            finally:
                q.stream.close()
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(3)


def negative_controls(row):
    checks = (
        (("before", "cpsr"), 4), (("before", "TPIDR_EL1"), 1), (("before", "pc"), 4),
        (("before", "sp"), 1), (("before", "x0"), row["before"]["sp"]),
        (("before", "TCR_EL1"), 1 << 14), (("before", "TCR_EL1"), 1 << 59),
        (("before", "TTBR0_EL1"), 1 << 36), (("before", "SCTLR"), 1),
        (("descriptors", 0, 0), 8), (("descriptors", 0, 1), 1), (("descriptors", 1, 1), 2),
        (("descriptors", 2, 1), 1 << 60), (("descriptors", 0, 1), 1 << 61),
        (("descriptors", 3, 1), 1 << 6), (("descriptors", 3, 1), 1 << 7),
        (("descriptors", 3, 1), 1 << 10), (("descriptors", 3, 1), 1 << 54),
        (("descriptors", 3, 1), 1 << 36), (("pa",), 4), (("first",), 1),
        (("pa_sha256",), None), (("va_sha256",), None),
        (("after", "pc"), 4), (("after", "x0"), 16), (("after", "TTBR0_EL1"), 4096),
        (("after", "cpsr"), 4), (("after", "TPIDR_EL1"), 1),
    )
    for keys, mask in checks:
        altered = deepcopy(row)
        obj = altered
        for key in keys[:-1]:
            obj = obj[key]
        field = keys[-1]
        obj[field] = obj[field] ^ mask if mask else "0" * 64
        try:
            el0.replay(altered, *ARGS)
        except ValueError as exc:
            if str(exc).startswith("EL0: "):
                continue
            raise
        raise AssertionError(("accepted mutation", keys, mask))
    el0.replay(row, *ARGS)
    return len(checks)


def run(work=None):
    with tempfile.TemporaryDirectory(dir=work) as folder:
        tmp = Path(folder).resolve()
        row = experiment(tmp)
        digest = sha256((tmp / "test.elf").read_bytes()).hexdigest()
    row = json.loads(json.dumps(row))
    el0.replay(row, *ARGS)
    return dict(scope="SYNTHETIC_EL0_OBSERVER_ONLY", physical_handoff="HOLD",
                boot_demonstrated=False, pid1_observed=False, test_elf_sha256=digest,
                rejected=negative_controls(row), capture=row)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--work", type=Path, help="parent of a temporary directory")
    print(json.dumps(run(cli.parse_args().work), indent=2))
