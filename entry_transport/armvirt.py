"""ArmVirt-only negative controls for chain/load.inc with the saved M3 PE."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

from chain import esp
from entry_board.labels import _json
from handoff.observe import FW, FW_SHA256, QMP, records
from . import _read, need, sha


PROFILE = "armvirt-m3-read-v1"
PE = "28a784ed42a8d6b2eacbe00ee39df9a9494bcf9924fd34b41e18cd8f546e78e0"
M3 = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"
LOAD = "580fd7e8cb5811862848f34d8c67993991fda5cd29da128a2f464652a70851f7"
BASE, PA, ARGS = 0x4635F000, 0x108004000, 0x1107FC000
N = 0x1F7FC000
DEVICE_ERROR = 0x8000000000000007
# File length difference, sector to fail on the private virtual block device.
CASES = {"short": (-1, None), "extra": (1, None), "exact-invalid-adt": (0, None),
         "first-io": (0, 2528), "tail-io": (0, 1034592)}
HEAD = b"READTEST"
TAIL = bytes.fromhex("5375ca")
MODE = "Read-only sparse negative controls. No Mach-O, EBS or kernel execution."


def inputs(saved):
    """Use a fixed local firmware, package and application. Never execute archived argv."""
    run = Path(saved)
    raw = _read(run/"result.json", 186939)
    need(sha(raw) == M3, "unknown M3 result")
    report = _json(raw)
    work = run.parents[1]/"handoff/run-W3ZPE8/0"
    app = work/"Opd2511B22Pkg/Application"
    efi = _read(work/"esp/EFI/BOOT/BOOTAA64.EFI", 14848)
    need(sha(efi) == report["efi_sha256"] == report["esp"]["efi_sha256"] == PE,
         "different PE, recorded instruction offsets are invalid")
    need(sha(_read(app/"load.inc", 3501)) == LOAD == sha(_read(Path(esp.__file__).with_name("load.inc"), 3501)),
         "loader source drift")
    need(_read(app/"Payload.h", 255) == _read(run/"Payload.h", 255), "staged header")
    files = {name: _read(run/name, size) for name, size in (
        ("before.bin", 1344), ("after.bin", 1344), ("Payload.h", 255), ("layout.json", 720),
        ("audit.json", 1053), ("boot_args.input", 1152), ("boot_args.bin", 1152))}
    need(all(sha(blob) == report["files"][name] for name, blob in files.items()), "changed M3 witness")
    layout, audit, ram = _json(files["layout.json"]), _json(files["audit.json"]), report["ram_fixture"]
    need(audit["sha256"] == report["kernel_sha256"] and audit["segments"] == 10 and
         int(layout["kernel_pa"], 16) == PA and int(layout["args_pa"], 16) == ARGS and
         int(layout["adt_pa"], 16) == ARGS+4096 and layout["tree_bytes"] == 10404 and
         int(ram["pa"], 16) == ARGS+16384 and ram["size"] == 368 << 20 and
         int(ram["pa"], 16)+ram["size"] == int(layout["top_pa"], 16) == PA+N and
         ram["window"] == 768 << 20, "different guest file or RAM geometry")
    patch = bytearray(files["boot_args.input"])
    need(not any(patch[40:88]), "nonempty initial video arguments")
    struct.pack_into("<6Q", patch, 40, *layout["video"])
    need(patch == files["boot_args.bin"], "unexpected changes outside guest video arguments")
    before, after = (records(files[name]) for name in ("before.bin", "after.bin"))
    need(before[2:5] == after[2:5] == (0x4632F000, BASE, 0xD000) and
         after[14:16] == (0x108000000, 0x30004000), "unexpected PE mapping or reservation")
    need(esp.PAYLOAD == N == report["esp"]["payload_bytes"] and
         esp.IMAGE == report["esp"]["payload_offset"] == 2528*512, "ESP layout")
    need(FW.is_file() and not FW.is_symlink() and FW.stat().st_size <= 8 << 20 and
         sha(FW.read_bytes()) == FW_SHA256 == report["firmware_sha256"], "ArmVirt firmware drift")
    return efi


def medium(folder, efi, kind):
    """Create a new sparse file. The archived disk, kernel and APFS image are never opened."""
    delta, fault = CASES[kind]
    # The canonical header builder checks the byte count but never reads the
    # payload. Linux provides lazy zero pages. No 504 MiB copy or disk write.
    header = esp._header(efi, bytes(N))
    struct.pack_into("<I", header, esp.ROOT+2*32+28, N+delta)
    if delta == 1:
        # The extra byte needs an additional FAT16 cluster in both copies.
        extra = 5 + N//esp.CLUSTER
        for start in (esp.FAT, esp.FAT + esp.FAT_SECTORS*esp.SECTOR):
            struct.pack_into("<HH", header, start+2*(extra-1), extra, 0xffff)
    path = folder/esp.NAME
    with path.open("xb") as f:
        f.write(header)
        f.write(HEAD)
        f.seek(esp.IMAGE+N-2)
        f.write(TAIL)
        f.truncate(esp.DISK)
        os.fchmod(f.fileno(), 0o400)
    esp._sealed(path.stat())
    need(path.stat().st_blocks*512 < 4 << 20, "ESP is not sparse")
    if fault is not None:
        with (folder/"fault.ini").open("x") as f:
            f.write('[inject-error]\nevent = "read_aio"\nsector = "%d"\nerrno = "5"\nonce = "on"\n' % fault)
    return ("blkdebug:fault.ini:" if fault is not None else "") + esp.NAME


def sectors(text):
    """Join virtio reads and completions, discarding transient host pointers."""
    pending, rows = {}, []
    for line in text.splitlines():
        match = re.fullmatch(r"virtio_blk_(handle_read|req_complete) vdev (\S+ req \S+) (.+)", line)
        need(match, "write or unknown block event")
        event, token, tail = match.groups()
        if event == "handle_read":
            request = re.fullmatch(r"sector (\d+) nsectors (\d+)", tail)
            need(request and token not in pending, "invalid block request")
            lba, count = map(int, request.groups())
            need(count and (lba+count)*512 <= esp.DISK, "read outside virtual disk")
            pending[token] = [lba, count]
            if (lba+count)*512 > esp.IMAGE:
                rows.append(pending[token])
        else:
            status = re.fullmatch(r"status ([01])", tail)
            need(status, "invalid block completion")
            r = pending.pop(token, None)
            # QEMU also reports successful completions for non-data requests.
            if int(status[1]):
                need(r and r[0]*512 >= esp.IMAGE, "unrelated I/O error")
            if r:
                r.append(int(status[1]))
    need(not pending, "incomplete block trace")
    return rows


def _next(g, *rvas):
    """Stop at the first matching PE instruction using QEMU execution breakpoints."""
    for rva in rvas:
        need(g.request(f"Z1,{BASE+rva:x},4") == "OK", "breakpoint")
    stopped = g.request("c")
    pc = g.read("pc")
    need(stopped[:3] in ("S05", "T05") and pc-BASE in rvas, "unexpected guest stop")
    for rva in rvas:
        need(g.request(f"z1,{BASE+rva:x},4") == "OK", "remove breakpoint")
    return pc-BASE


def observe(g):
    def word(address):
        return int.from_bytes(g.memory(address, 8), "little")

    def args(n):
        return [g.read(f"x{i}") for i in range(n)]

    # PE hash and actual mapped base are pinned. No instruction, register
    # or memory writes. A path to the dwell stall or EBS fails this test.
    for rva in (0x2098, 0x2e78):
        need(g.request(f"Z1,{BASE+rva:x},4") == "OK", "guard stop")
    g.until(BASE+0x1db4)
    alloc = args(4)
    ptr = alloc[3]
    alloc[3] = word(ptr)
    g.until(BASE+0x1db8)
    alloc.extend((g.read("x0"), word(ptr)))
    g.until(BASE+0x1e40)
    root, _, name, mode, attr = args(5)
    need(g.memory(name, 22) == "\\IMAGE.BIN\0".encode("utf-16le") and (mode, attr) == (1, 0),
         "guest did not request IMAGE.BIN read-only")
    g.until(BASE+0x1e54)
    file, size, dest = args(3)
    need(dest == PA and g.memory(PA, len(HEAD)) == bytes(len(HEAD)) and
         g.memory(PA+N-2, 3) == bytes(3), "initial guest destination")
    read = [dest, word(size)]
    g.until(BASE+0x1e58)
    read.extend((g.read("x0"), word(size)))
    head, tail = g.memory(PA, len(HEAD)).hex(), g.memory(PA+N-2, 3).hex()
    eof = []
    if _next(g, 0x1e84, 0x1ea0) == 0x1e84:
        same_file, count, extra = args(3)
        need(same_file == file and count == size and not PA <= extra < PA+N, "EOF destination")
        eof = [word(count)]
        g.until(BASE+0x1e88)
        eof.extend((g.read("x0"), word(count)))
        if eof[-1]:
            eof.append(g.memory(extra, 1).hex())
        g.until(BASE+0x1ea0)
    need(g.read("x0") == file, "file close")
    g.until(BASE+0x1ea4)
    close = [g.read("x0")]
    g.until(BASE+0x1eb8)
    need(g.read("x0") == root, "root close")
    g.until(BASE+0x1ebc)
    close.append(g.read("x0"))
    rejected = g.read("x21") & 1
    g.until(BASE+0x20a0)
    video = list(struct.unpack("<6Q", g.memory(ARGS+0x28, 48)))
    g.until(BASE+0x1698)
    free = args(2)
    g.until(BASE+0x169c)
    free.append(g.read("x0"))
    g.until(BASE+0x11fc)
    return dict(allocation=alloc, read=read, first_bytes=head, boundary=tail,
                eof=eof, close=close, io_rejected=rejected, video=video,
                witness_free=free, efi_return=g.read("x0"))


def run(temp, kind, efi):
    # chain.run imports entry as a module. Do not shadow it with an entry
    # namespace package during test discovery or report-only replay.
    from chain.run import RSP
    medium_arg = medium(temp, efi, kind)
    (temp/"events").write_text("virtio_blk_handle_read\nvirtio_blk_handle_write\nvirtio_blk_req_complete\n")
    cmd = [
        "qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
        "-cpu", "max,lpa2=off,cntfrq=19200000", "-m", "4096", "-smp", "1",
        "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none",
        "-no-reboot", "-device", "ramfb", "-bios", str(FW), "-icount", "shift=0,align=off,sleep=on",
        "-drive", f"if=none,format=raw,file={medium_arg},id=e,readonly=on",
        "-device", "virtio-blk-device,drive=e", "-S", "-qmp", "unix:q,server=on,wait=off",
        "-gdb", "unix:g,server=on,wait=off", "-trace", "events=events,file=io.trace",
    ]
    serial = temp/"serial.log"
    with serial.open("xb") as log:
        proc = subprocess.Popen(cmd, cwd=temp, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+8
        while not all((temp/name).is_socket() for name in ("q", "g")):
            need(proc.poll() is None and time.monotonic() < deadline, "ArmVirt startup")
            time.sleep(.05)
        with socket.socket(socket.AF_UNIX) as qc, socket.socket(socket.AF_UNIX) as gc:
            qc.settimeout(8)
            qc.connect(str(temp/"q"))
            q = QMP(qc)
            gc.connect(str(temp/"g"))
            g = RSP(gc)
            gc.settimeout(60)
            row = observe(g)
            q.call("quit")
            q.stream.close()
            need(proc.wait(timeout=8) == 0, "ArmVirt exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    row["blocks"] = sectors((temp/"io.trace").read_text())
    serial_text = serial.read_text(errors="replace")
    need(f"Loading driver at 0x{BASE:011X} EntryPoint=0x{BASE+4096:011X} QemuRamWitness.efi"
         in serial_text, "guest PE base")
    row["witness"] = [line[4:] for line in serial_text.splitlines() if line.startswith("B28 ")]
    return row


def verify(kind, row):
    delta, fault = CASES[kind]
    need(set(row) == {"blocks", "allocation", "read", "first_bytes", "boundary", "eof", "close",
                      "io_rejected", "video", "witness_free", "efi_return", "witness"},
         "unexpected measurement fields")
    # Prevent booleans and floats from impersonating EFI status or byte counts.
    def typed(value):
        return type(value) in (int, str) or (type(value) is list and all(typed(i) for i in value))
    need(all(typed(value) for value in row.values()), "unexpected measurement type")
    blocks = [[2528, 1032064, int(fault == 2528)]]
    if fault != 2528:
        blocks.append([1034592, 128, int(fault == 1034592)])
    need(row["blocks"] == blocks, "unexpected virtio read shape or error")
    need(row["allocation"] == [2, 2, 0x30004, 0x108000000, 0, 0x108000000], "guest allocation")
    count = 0 if fault else min(N, N+delta)
    need(row["read"] == [PA, N, DEVICE_ERROR if fault else 0, count], "read result")
    expected_head = bytes(len(HEAD)) if fault == 2528 else HEAD
    need(row["first_bytes"] == expected_head.hex(), "partial leading bytes")
    tail = "000000" if fault else ("530000" if delta < 0 else "537500")
    need(row["boundary"] == tail, "bytes copied past EOF or outside payload")
    eof = [] if count < N else ([1, 0, 1, "ca"] if delta else [1, 0, 0])
    need(row["eof"] == eof and row["close"] == [0, 0], "EOF or close")
    exact = kind == "exact-invalid-adt"
    need(row["io_rejected"] == int(not exact), "incorrect file decision")
    video = [0x46ca0000, 1, 3200, 800, 600, 32] if exact else [0]*6
    need(row["video"] == video, "GOP mutation boundary")
    need(row["witness_free"] == [0x4632f000, 48, 0] and row["efi_return"] == DEVICE_ERROR,
         "unexpected cleanup or EFI return")
    serial = row["witness"]
    need(type(serial) is list and all(type(s) is str and s.strip() for s in serial),
         "witness text")
    stages = [s.split()[0] for s in serial]
    need(stages == ("BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK "
                    "BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK CLOCK RESTORE_BEGIN RESTORE_OK "
                    "FREE_OK HOLD").split() and serial[-1] == "HOLD DWELL" and
         re.fullmatch(r"CLOCK 0000000080000000 000000000124F800 [0-9A-F]{16}", serial[14]) and
         re.fullmatch(r"BACKUP_OK [0-9A-F]{16}", serial[9]) and
         serial[-3] == "RESTORE_OK "+serial[9].split()[1], "witness, restore or handoff")


def capture(saved, output):
    efi = inputs(saved)
    output = Path(output)
    need(not output.exists() and not output.is_symlink(), "use a new output file")
    cases = {}
    for kind in CASES:
        with tempfile.TemporaryDirectory(prefix="read-", dir=output.parent) as name:
            cases[kind] = run(Path(name).resolve(), kind, efi)
        verify(kind, cases[kind])
    result = dict(profile=PROFILE, m3_sha256=M3, efi_sha256=PE, loader_sha256=LOAD,
                  firmware_sha256=FW_SHA256, physical_handoff="HOLD", scope=MODE, cases=cases)
    with output.open("x") as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write("\n")


def replay(path):
    path = Path(path)
    length = path.lstat().st_size
    need(0 < length < 64*1024, "read contract report length")
    doc = _json(_read(path, length))
    cases = doc.pop("cases")
    need(doc == dict(profile=PROFILE, m3_sha256=M3, efi_sha256=PE, loader_sha256=LOAD,
                     firmware_sha256=FW_SHA256, physical_handoff="HOLD", scope=MODE)
         and type(cases) is dict and set(cases) == set(CASES), "report provenance or cases")
    for kind, row in cases.items():
        verify(kind, row)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path)
    cli.add_argument("--capture", type=Path, metavar="SAVED_M3",
                     help="Run local isolated ArmVirt controls and create a new report.")
    args = cli.parse_args()
    try:
        if args.capture is not None:
            capture(args.capture, args.report)
        replay(args.report)
    except (OSError, ValueError, subprocess.SubprocessError, TypeError, KeyError, IndexError,
            RecursionError, struct.error) as exc:
        cli.exit(1, f"ArmVirt load contract rejected: {exc}\n")
    print("Five ArmVirt negative controls checked. Physical handoff HOLD.")


if __name__ == "__main__":
    main()
