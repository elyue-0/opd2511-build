"""Host-only B28 pixel tests. Supply a completed physical/panel.py run.

The board inputs are test vectors, never captures. The second run uses the
saved ArmVirt pixels. Only a temporary native UBSan test executable is run.
"""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
VISUAL = "e69a6513804fccbd0dcf070e70534592a88356f34ce08aa5f167b51e4577a0ff"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def core(pkg):
    """Extract whole host-compatible declarations/functions without editing bodies."""
    app = pkg / "Application"
    common = (app / "Common.c").read_text()
    obs = (app / "Observation.h").read_text()
    witness = (app / "witness.inc").read_text()
    require(hashlib.sha256((pkg / "Library/Visual.h").read_bytes()).hexdigest() == VISUAL,
            "unexpected B27Rewrite variant")

    def section(source, start, stop):
        require(source.count(start) == 1, "source drift " + start)
        i = source.index(start)
        return source[i:source.index(stop, i)]

    prefix, label = witness.split('#include "Observation.h"')
    daif = "PreDaif" in obs
    require(daif == ("PostDaif" in obs) == ("PanelLabel" in label), "incomplete DAIF update")
    source = "".join((
        section(common, "typedef struct {", "STATIC B22_MAP Initial;"),
        prefix, section(obs, '#include "Tile.h"', "STATIC B22_MAP First;"),
        section(obs, "STATIC UINT32 Color(", "#endif"), label,
        section(common, "STATIC UINT64 RgbHash(", "STATIC BOOLEAN Blt("),
        section(common, "STATIC BOOLEAN Pattern(", "/* Following the first attempt"),
    ))
    return source, daif


def board_words(label, fields, stage, daif):
    """Independent host expectation for each BGRX pixel, without the reserved byte."""
    mpidr, hz, first, final, pre, post = fields
    header = (0xc0 | ((stage-1) << 4) | ((pre if stage == 1 else post) >> 6)) if daif else 0xa0 | stage
    data = bytes([header]) + mpidr.to_bytes(5, "little") + struct.pack(
        "<IQI", hz, first if stage == 1 else final, label)
    data += struct.pack(">H", binascii.crc_hqx(data, 0xffff))
    bits = f"{int.from_bytes(data, 'big'):0192b}" + ("1001" if stage == 1 else "0110")
    cells = iter(bits)
    rows = []
    for y in range(16):
        row = []
        for x in range(16):
            if x in (0, 15) or y in (0, 15):
                word = 0x0080ff if x == y == 0 else (0x00ff40 if stage == 1 else 0xff4000)
            else:
                word = 0xffffff if int(next(cells)) ^ ((x+y) % 2) else 0
            row.extend([word] * 6)
        rows.extend(row * 6)
    return struct.pack("<9216I", *rows)


def run(folder):
    pkg = folder / "Opd2511B22Pkg"
    report = json.loads((folder / "review.json").read_bytes())
    ids = json.loads((folder / "ids.json").read_bytes())
    require(ids == report["labels"] and ids["board"] >> 28 == 13 and ids["virt"] >> 28 == 4
            and report["physical_execution"] is False and report["physical_handoff"] == "HOLD"
            and report["direct_stores"] == 9216, "wrong run profile")
    source, daif = core(pkg)

    def saved(name):
        buf = (folder / name).read_bytes()
        require(hashlib.sha256(buf).hexdigest() == report["files"][name], "capture drift " + name)
        return buf

    def capture(stage):
        frame = saved("Qemu/" + stage + ".bgrx")
        require(len(frame) == 800 * 600 * 4, "unexpected ArmVirt framebuffer")
        tile = bytearray().join(frame[3200*y+352*4:3200*y+448*4] for y in range(252, 348))
        tile[3::4] = bytes(9216)  # exercise every reserved byte independently in C
        return tile

    addr, = re.findall(rb"Ramfb: Framebuffer at (0x[0-9a-fA-F]+), 3072 kB, 768 pages",
                       saved("Qemu/serial.log"))
    pre, post = (report["qemu"][k] for k in ("pre", "post"))
    require(pre["tile_id"] == post["tile_id"] == ids["virt"] and
            pre["mpidr"] == post["mpidr"] and pre["hz"] == post["hz"] and
            daif == ("daif" in pre) == ("daif" in post), "inconsistent ArmVirt inputs")
    armvirt = (pre["mpidr"], pre["hz"], pre["map_hash"], post["map_hash"],
               pre.get("daif", 0), post.get("daif", 0))
    # Synthetic host values selected to exercise Aff3, distinct byte orders and interrupt masks.
    board = (0x0180010203, 19_200_000, 0x0123456789abcdef, 0xfedcba9876543210, 0x300, 0x3c0)
    with tempfile.TemporaryDirectory(prefix="panel-pixels-") as d:
        temp = Path(d)
        (temp / "pixel_core.inc").write_text(source)
        for key, fields in (("board", board), ("virt", armvirt)):
            exe = temp / key
            subprocess.run([
                "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=all", "-DB27_NO_EBS=1",
                f"-DB22_BOARD={int(key == 'board')}", f"-DHAS_DAIF={int(daif)}",
                f"-DEXPECT_ID={ids[key]}U", f"-DQEMU_BASE={int(addr, 16)}ULL",
                "-I", temp, "-I", folder / "host-tests", "-I", pkg / "Library",
                "-I", pkg / "Application", HERE / "test_pixels.c", "-o", exe,
            ], check=True)
            if key == "board":
                words = b"".join(board_words(ids[key], fields, i, daif) for i in (1, 2))
            else:
                words = capture("pre") + capture("post")
            result = subprocess.check_output([exe], input=struct.pack("<6Q", *fields) + words)
            if key == "virt" and "changed_pixels" in report:
                require(result.endswith(f' changed={report["changed_pixels"]}\n'.encode()), "RGB delta")
            print(result.decode().strip())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path)
    run(cli.parse_args().run.resolve())
