"""Run one checked raw arm64e function image in a disposable, diskless TCG guest."""
from contextlib import contextmanager
import socket
import struct
import subprocess
import time

from board_timing.check import need
from handoff.guest_rsp import RSP
from handoff.observe import QMP

LOAD, END, STACK = 0x40400000, 0x40500000, 0x41fe0000


def inspect(work, stem):
    obj = (work / (stem + ".o")).read_bytes()
    image = (work / (stem + ".macho")).read_bytes()
    need(struct.unpack_from("<4I", obj) == (0xfeedfacf, 0x100000c, 0x80000002, 1), "arm64e object")
    # LLD 22 emits an ARM64_ALL container. Check its actual segment file layout
    # before any raw load.
    magic, arch, subtype, kind, count, extent, flags = struct.unpack_from("<7I", image)
    need((magic, arch, subtype, kind) == (0xfeedfacf, 0x100000c, 0, 2) and flags & 1 and
         32 + extent < len(image) < END - LOAD, "unexpected Mach-O")
    offset = 32
    segs = {}
    for _ in range(count):
        cmd, size = struct.unpack_from("<2I", image, offset)
        need(8 <= size <= 32 + extent - offset, "bad load command")
        if cmd == 0x19:
            name, va, span, pos, length = struct.unpack_from("<16s4Q", image, offset + 8)
            name = name.rstrip(b"\0")
            if name != b"__PAGEZERO":
                need(name not in segs and va == LOAD + pos and length == span and
                     pos + length <= len(image), "raw mapping")
                segs[name] = (va, va + length)
        if cmd == 0x80000022:
            need(not any(struct.unpack_from("<8I", image, offset + 8)), "unexpected fixups")
        offset += size
    need(offset == 32 + extent and set(segs) == {b"__TEXT", b"__DATA", b"__LINKEDIT"}, "segments")
    out = subprocess.check_output(["llvm-nm-22", "-n", work / (stem + ".macho")], text=True, timeout=10)
    return image, segs, out


def machine(*, cpus=1, gic=False, dump=False):
    model = "virt,accel=tcg,secure=off,virtualization=off"
    if gic:
        model += ",gic-version=3,dtb-randomness=off"
    if dump:
        model += ",dumpdtb=virt.dtb"
    return ["qemu-system-aarch64", "-machine", model, "-cpu", "max,lpa2=off,cntfrq=19200000",
            "-smp", str(cpus), "-m", "32", "-S", "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "none", "-nic", "none", "-no-reboot"]


class CheckedGuest(RSP):
    """Compare larger ranges through the local monitor while stopped at a breakpoint."""

    def __init__(self, gs, monitor, work):
        super().__init__(gs)
        self.monitor = monitor
        self.snapshot = work / "loaded.bin"

    def compare(self, address, expected):
        need(0x40000000 <= address < address + len(expected) <= 0x42000000, "outside test RAM")
        self.monitor.call("pmemsave", val=address, size=len(expected), filename=str(self.snapshot))
        need(self.snapshot.read_bytes() == expected, "guest RAM readback")


@contextmanager
def guest(work, stem, *, files=(), cpus=1, gic=False, icount=False):
    (work / "end.bin").write_bytes(bytes.fromhex("00000014"))
    cmd = machine(cpus=cpus, gic=gic)
    if icount:
        # Only deadline fixtures opt in. Keep wall time, including any host
        # descheduling, out of relative TVAL writes. Allow sleeping in WFI.
        need(cpus == 1, "icount fixture requires one CPU")
        cmd += ["-icount", "shift=3,align=off,sleep=on"]
    cmd += ["-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off"]
    if gic:
        cmd += ["-trace", "events=events,file=trace"]
    for filename, address in ((stem + ".macho", LOAD), ("end.bin", END), *files):
        cmd += ["-device", f"loader,file={filename},addr={address:#x},force-raw=on"]
    proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while not ((work / "g").exists() and (work / "q").exists()):
            need(proc.poll() is None and time.monotonic() < deadline, "TCG not ready")
            time.sleep(0.02)
        with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
            gs.connect(str(work / "g"))
            qs.settimeout(8)
            qs.connect(str(work / "q"))
            q = QMP(qs)
            g = CheckedGuest(gs, q, work)
            need(g.read("cpsr") & 15 == 5 and g.read("VBAR") == 0, "expected EL1h reset")
            image = (work / (stem + ".macho")).read_bytes()
            g.compare(LOAD, image)
            for vector in (0, 0x200, 0x400):
                need(g.request(f"Z1,{vector:x},4") == "OK", "fault guard")
            yield g
            q.call("quit")
            need(proc.wait(timeout=8) == 0, "TCG exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=8)
