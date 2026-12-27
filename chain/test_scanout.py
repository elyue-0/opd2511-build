"""Replay a recorded QEMU GOP run and reject rehashed, inconsistent witnesses."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from verify_saved import verify


def read(folder, name):
    return json.loads((folder/name).read_bytes())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def mutate(work, case):
    report = read(work, "result.json")

    def save(name, data):
        if not isinstance(data, (bytes, bytearray)):
            data = json.dumps(data).encode()
        (work/name).write_bytes(data)
        report["files"][name] = digest(data)
        return digest(data)

    def raw(name):
        return bytearray((work/name).read_bytes())

    def pixel(name, index):
        data = raw(name)
        if name.endswith(".ppm"):
            off = len(b"P6\n800 600\n255\n") + 3*index
        else:
            off = 4*index
        for i in range(off, off+3):
            data[i] ^= 255
        save(name, data)

    if case in ("entry.bgrx", "stop.ppm"):
        pixel(case, 16*800+8)
    elif case in ("pre-EBS", "_gc_enable", "stop"):
        # Keep QMP monitor RGB and physical RAM BGRX in perfect agreement.
        index = 252*800+352 if case == "pre-EBS" else 16*800+8
        for suffix in (".ppm", ".bgrx"):
            pixel(case+suffix, index)
    elif case.startswith("vc."):
        name = "_panic-translations.json"
        records = read(work, name)
        item = records["reads"][case]
        if case == "vc.first":
            # The saved translation is internally consistent, but no longer
            # maps the physical framebuffer identified by UEFI.
            part = item["pages"][0]
            leaf = part["path"][-1]
            leaf[1] = hex(int(leaf[1], 16) ^ 0x1000)
            part["pa"] = hex(int(part["pa"], 16) ^ 0x1000)
        else:
            data = bytearray.fromhex(item["raw"])
            if case == "vc.font":
                data[16*65] ^= 1
            else:
                data[101] = ord("A") if data[101] != ord("A") else ord("B")
            item.update(raw=data.hex(), sha256=digest(data))
        save(name, records)
    elif case in ("stride", "command"):
        layout = read(work, "layout.json")
        blob = raw("boot_args.bin")
        if case == "stride":
            layout["video"][2] += 4
            struct.pack_into("<Q", blob, 0x38, layout["video"][2])
        else:
            inp = raw("boot_args.input")
            off = inp.index(b"vc-text=1") + 8
            inp[off] = blob[off] = ord("0")
            layout["command_line"] = inp[0x6c:].split(b"\0")[0].decode()
            layout["efi_input_sha256"] = save("boot_args.input", inp)
        layout["boot_args_sha256"] = save("boot_args.bin", blob)
        save("layout.json", layout)
    elif case == "clock":
        cmd = read(work, "args.json")
        cmd[cmd.index("-icount")+1] = "shift=0,align=off,sleep=off"
        save("args.json", cmd)
    elif case == "dram-size":
        tree = raw("qemu.adt")
        off = tree.index(b"dram-size".ljust(32, b"\0") + struct.pack("<I", 8)) + 36
        struct.pack_into("<Q", tree, off, report["guest_ram_bytes"] // 2)
        layout = read(work, "layout.json")
        report["adt_va_sha256"] = layout["adt_sha256"] = save("qemu.adt", tree)
        save("layout.json", layout)
    elif case == "prefix":
        post = raw("after.bin")
        layout = read(work, "layout.json")
        start, size = int(layout["kernel_pa"], 16), layout["window"]
        struct.pack_into("<QQ", post, 0x480+14*8, start, size)
        report["reservation"].update(start=hex(start), size=size, prefix=0)
        save("after.bin", post)
    elif case in ("identity", "KVA"):
        # Truncate only the physical block in a valid AF-set L2 descriptor.
        regs = read(work, "before_tcr.json")
        va = int(regs["x23" if case == "identity" else "x22"], 16)
        table = raw("bootstrap.bin")
        root = int(regs["x25"], 16)
        l1 = (0 if case == "identity" else 4096) + 8*((va >> 30) & 511)
        child = struct.unpack_from("<Q", table, l1)[0] & 0x0000fffffffff000
        l2 = child-root + 8*((va >> 21) & 511)
        desc, = struct.unpack_from("<Q", table, l2)
        if not desc & 0x0000ffff00000000:
            raise ValueError("requires a high physical block")
        struct.pack_into("<Q", table, l2, desc & ~0x0000ffff00000000)
        report["table_sha256"] = save("bootstrap.bin", table)
    else:
        raise ValueError(case)
    (work/"result.json").write_text(json.dumps(report))


def run(folder, kernel, sha256):
    verify(folder, kernel, sha256)
    if not read(folder, "result.json").get("scanout"):
        raise ValueError("requires a recorded scanout")
    for case, reason in (
        ("entry.bgrx", "scanout and guest RAM differ at entry"),
        ("stop.ppm", "scanout and guest RAM differ at stop"),
        ("pre-EBS", "B28 pre-EBS tile mismatch"),
        ("_gc_enable", "GOP not retained at _gc_enable"),
        ("stop", "console glyph mismatch at cell 101"),
        ("vc.characters", "console glyph mismatch at cell 101"),
        ("vc.font", "wrong kernel font"),
        ("vc.first", "framebuffer mapping"),
        ("stride", "GOP handoff drift"),
        ("command", "GOP handoff drift"),
        ("clock", "clock options mismatch"),
        ("dram-size", "SecureDT DRAM"),
        ("prefix", "reservation misses bootstrap bytes"),
        ("identity", "bad identity mapping"),
        ("KVA", "bad KVA mapping"),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for src in folder.iterdir():
                if src.is_file() and not src.is_symlink():
                    shutil.copyfile(src, work/src.name)
            mutate(work, case)
            try:
                verify(work, kernel, sha256)
            except ValueError as exc:
                if str(exc) != reason:
                    raise
            except subprocess.CalledProcessError as exc:
                from adt import OUT
                if (case != "dram-size" or exc.returncode != 3 or
                    exc.cmd[:3] != [OUT/"host/check", work/"boot_args.bin", work/"qemu.adt"]):
                    raise
            else:
                raise ValueError("accepted false scanout evidence: "+case)
            print("rejected", case, reason, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    a = p.parse_args()
    run(a.folder, a.kernel, a.sha256)
