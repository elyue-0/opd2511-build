"""Bounded direct ArmVirt observer. Requires a private, size-limited cgroup."""
from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import socket
import struct
import subprocess
import time

from .compare import CI, HERE, KERNEL_SHA, SYMBOLS, Image, need, sealed, digest
from .mapping import RECEIPT

FB = 0x46ca0000
PA = 0x886004000
ARGS = 0x887a24000
ENTRY = 0x88654d490
LINK = 0xfffffff007004000
PLANE = 800*600*4
EXTRA = {"_initialize_screen", "_vinfo", "_kernel_map", "_ml_io_map_unmappable",
         "_PE_create_console", "_gc_enable", "_ExceptionVectorsBase", "_virtual_space_start",
         "_pmap_map_bd_with_options"}
LIMIT = 512 << 20
PANEL_LIMIT = 1024 << 20
PANEL_BASE = 0xfc800000
PANEL_TOP = 0x887a24000
PANEL_END = 0xff300000
PANEL_WIDTH, PANEL_HEIGHT = 3392, 2400
PANEL_SIZE = PANEL_WIDTH*PANEL_HEIGHT*4
SETUP = "0c9be3b55ef4259fa8c7ddf37f2998ba6a3b8b4b57f396829cca5b78a3d6c164"


def budget(*, panel=False):
    limit = PANEL_LIMIT if panel else LIMIT
    domain = Path("/proc/self/cgroup").read_text().strip()
    need(domain.startswith("0::/") and "\n" not in domain, "require a private cgroup v2")
    folder = Path("/sys/fs/cgroup")/domain[4:]
    def get(key):
        return (folder/("memory."+key)).read_text().strip()
    need(get("max") == str(limit) and get("swap.max") == "0", "memory limit or swap")
    events = {k: int(v) for k, v in (row.split() for row in get("events").splitlines())}
    need(not any(events[k] for k in ("oom", "oom_kill", "max")), "memory cap reached")
    return dict(peak=int(get("peak")), limit=limit, swap=0, events=events)


def prepare(archive, work=None):
    receipt = json.loads(sealed(archive/"result.json", RECEIPT))
    need(receipt["kernel_sha256"] == KERNEL_SHA and not receipt["fileset"] and receipt["scanout"],
         "wrong ordinary archive")
    def get(name):
        return sealed(archive/name, receipt["files"][name])
    boot, tree, plane = get("boot_args.bin"), get("qemu.adt"), get("entry.bgrx")
    va, pa, size, top = struct.unpack_from("<4Q", boot, 8)
    need((va, pa, size, top) == (LINK, PA, 256 << 20, 0x887a28000) and
         int(receipt["entry_pa"], 16) == ENTRY and int(receipt["args_pa"], 16) == ARGS and
         struct.unpack_from("<6Q", boot, 0x28) == (FB, 1, 3200, 800, 600, 32) and
         len(plane) == PLANE and len(boot) == 1152 and len(tree) < 4096, "archive layout")
    raw = sealed(CI/"mach.opd2511.standalone", KERNEL_SHA)
    link = Image(raw, SYMBOLS | EXTRA)
    need(link.symbols["__start"] + PA - LINK == ENTRY, "ordinary trampoline")
    buf = bytearray(top-pa)
    p = 32
    for _ in range(struct.unpack_from("<I", raw, 16)[0]):
        cmd, n = struct.unpack_from("<II", raw, p)
        if cmd == 0x19:
            addr, mem, off, length = struct.unpack_from("<4Q", raw, p+24)
            if mem:
                need(va <= addr <= va+len(buf)-mem and length <= mem, "segment layout")
                buf[addr-va:addr-va+length] = raw[off:off+length]
        p += n
    buf[ARGS-pa:ARGS-pa+len(boot)] = boot
    buf[ARGS-pa+4096:ARGS-pa+4096+len(tree)] = tree
    need(digest(buf) == receipt["payload_sha256"], "historical payload reconstruction")
    if work is not None:
        (work/"payload.bin").write_bytes(buf)
        (work/"frame.bin").write_bytes(plane)
    return link, digest(buf)


def assemble(work):
    for cmd in (["aarch64-linux-gnu-as", "-o", "fb.o", str(HERE/"ramfb.S")],
                ["aarch64-linux-gnu-ld", "-Ttext=0x40400000", "-o", "fb.elf", "fb.o"],
                ["aarch64-linux-gnu-objcopy", "-O", "binary", "fb.elf", "fb.bin"]):
        subprocess.run(cmd, check=True, cwd=work, timeout=10)
    raw = (work/"fb.bin").read_bytes()
    need(len(raw) < 4096 and raw.count(struct.pack(">Q5I", FB, 0x34325258, 0, 800, 600, 3200)) == 1,
         "ramfb config")
    need(digest(raw) == SETUP, "QEMU ramfb helper changed")
    return digest(raw)


COMMAND = ["qemu-system-aarch64", "-machine",
           "virt,accel=tcg,secure=off,virtualization=off,gic-version=3,memory-backend=ram",
           "-cpu", "max,lpa2=off,cntfrq=19200000", "-m", "34816", "-smp", "1", "-nodefaults",
           "-object", "memory-backend-ram,id=ram,size=34G,reserve=off,prealloc=off,dump=off",
           "-icount", "shift=0,align=off,sleep=on",
           "-display", "none", "-monitor", "none", "-serial", "none", "-nic", "none", "-no-reboot",
           "-device", "ramfb", "-device", f"loader,file=payload.bin,addr={PA:#x},force-raw=on",
           "-device", f"loader,file=frame.bin,addr={FB:#x},force-raw=on",
           "-device", "loader,file=fb.bin,addr=0x40400000,cpu-num=0,force-raw=on", "-S",
           "-gdb", "unix:g,server=on,wait=off", "-qmp", "unix:q,server=on,wait=off"]


def transport(name, source):
    # entry is also a standalone script in this project. Avoid registering an
    # entry namespace package that shadows it in a later offline test.
    spec = importlib.util.spec_from_file_location(name, HERE.parent/source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, name)


def panel_command():
    cmd = COMMAND.copy()
    original = f"loader,file=frame.bin,addr={FB:#x},force-raw=on"
    need(cmd.count(original) == 1, "unexpected virtual display loader")
    cmd[cmd.index(original)] = f"loader,file=frame.bin,addr={PANEL_BASE:#x},force-raw=on"
    cmd[0] = "/usr/bin/qemu-system-aarch64"
    return cmd


@contextmanager
def guest(work, dest, *, panel=False):
    budget(panel=panel)
    command = panel_command() if panel else COMMAND
    RSP = transport("RSP", "entry/rsp.py")
    QMP = transport("QMP", "handoff/observe.py")
    # Confirm the actual virtual machine model exposes the MMIO layout used in ramfb.S.
    dt = [*command[:command.index("-device")+2]]
    dt[2] += ",dumpdtb=virt.dtb"
    subprocess.run(dt, cwd=work, timeout=10, check=True, stderr=subprocess.PIPE)
    reg = subprocess.check_output(["fdtget", "-tx", "virt.dtb", "/fw-cfg@9020000", "reg"], cwd=work)
    need(reg.split() == [b"0", b"9020000", b"0", b"18"], "virtual fw-cfg range")
    with (dest/"qemu.log").open("xb") as log:
        proc = subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        deadline = time.monotonic()+8
        while not all((work/name).exists() for name in ("q", "g")):
            need(proc.poll() is None and time.monotonic() < deadline, "QEMU launch")
            time.sleep(.015)
        with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
            qs.settimeout(10)
            qs.connect(str(work/"q"))
            gs.connect(str(work/"g"))
            q, g = QMP(qs), RSP(gs)
            try:
                yield q, g
                q.call("quit")
                need(proc.wait(timeout=8) == 0, "QEMU exit")
            except Exception:
                q.call("stop")
                print("paused", hex(g.read("pc")), hex(g.read("ESR_EL1")), flush=True)
                raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
