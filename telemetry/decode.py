"""Read a centered QEMU P6 capture or a manually located optical record.

Never infers hardware identity, map ownership or launch authority from pixels.
"""
import argparse
import binascii
import json
import re
from pathlib import Path


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def record(grid):
    # Top left locator and 59 other frame modules are checked separately.
    phase = grid[0][1]
    require(phase in ("pre", "post"), "phase border")
    inner = 0
    for y in range(16):
        for x in range(16):
            cell = grid[y][x]
            if x in (0, 15) or y in (0, 15):
                require(cell == ("origin" if x == y == 0 else phase), "incomplete frame")
            else:
                require(cell in (0, 1), "ambiguous data")
                inner = inner << 1 | (cell ^ ((x+y) & 1))
    stage = 1 if phase == "pre" else 2
    require(inner & 15 == (9 if stage == 1 else 6), "wrong trailer")
    data = (inner >> 4).to_bytes(24, "big")
    require(data[0] >> 4 == 0xb + stage, "phase mismatch")
    require(binascii.crc_hqx(data[:22], 0xffff) == int.from_bytes(data[22:], "big"), "record CRC")
    fields = dict(stage=stage, daif=(data[0] & 15) << 6,
                  mpidr=int.from_bytes(data[1:6], "little"),
                  hz=int.from_bytes(data[6:10], "little"),
                  map_hash=int.from_bytes(data[10:18], "little"),
                  tile_id=int.from_bytes(data[18:22], "little"))
    require(1_000_000 <= fields["hz"] <= 1_000_000_000 and
            fields["map_hash"] and fields["tile_id"], "invalid field")
    require(stage == 1 or fields["daif"] & 0xc0 == 0xc0, "post interrupt mask")
    return fields


def read_ppm(path):
    path = Path(path)
    require(path.stat().st_size <= 128 << 20, "capture too large")
    raw = path.read_bytes()
    m = re.match(rb"P6\s+([1-9]\d{0,4})\s+([1-9]\d{0,4})\s+255(?:\r\n|\n)", raw)
    require(m, "P6 header")
    w, h = map(int, m.groups())
    require(len(raw) == m.end()+3*w*h, "truncated or appended image")
    return w, h, memoryview(raw)[m.end():]


def decode_ppm(path):
    w, h, rgb = read_ppm(path)
    require((w,h) in ((800,600), (3392,2400), (96,96)), "unexpected screen")
    left, top = (w-96)//2, (h-96)//2
    palette = {b'\x00\x80\xff': "origin", b'\x00\xff\x40': "pre",
               b'\xff\x40\x00': "post", bytes(3): 0, b'\xff'*3: 1}
    grid = []
    for y in range(16):
        row = []
        for x in range(16):
            start = 3*((top+6*y)*w+left+6*x)
            pixel = bytes(rgb[start:start+3])
            require(pixel in palette, "unexpected pixel")
            for off in range(start, start+18*w, 3*w):
                require(rgb[off:off+18] == pixel*6, "partial module")
            row.append(palette[pixel])
        grid.append(row)
    return record(grid)


def pair(pre, post, expected):
    require(expected and pre["tile_id"] == post["tile_id"] == expected, "build label")
    require(pre["stage"] == 1 and post["stage"] == 2, "phase order")
    require((pre["mpidr"], pre["hz"]) == (post["mpidr"], post["hz"]), "counter or CPU drift")
    return dict(scope="optical observations only", physical_handoff="HOLD",
                physical_ebs="NOT_INDEPENDENTLY_VERIFIED", pre=pre, post=post)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pre", type=Path)
    ap.add_argument("post", type=Path)
    ap.add_argument("--tile-id", type=lambda v: int(v, 0), required=True)
    args = ap.parse_args()
    print(json.dumps(pair(decode_ppm(args.pre), decode_ppm(args.post), args.tile_id), indent=2))
