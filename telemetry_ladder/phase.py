"""Read the four coded optical frames. Never infers EBS status or CPU execution.

Use --pre, --violet, --cyan and --post for exact ArmVirt screens, --inspect
for one such screen or --diagnose FILE --quad ... for one camera sample.
Camera diagnostics cannot participate in a complete sequence. A center crop
can miss interrupted writes, changes between exposures and near-endpoint blends.
Supply the candidate label from a separate review of the executable.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import zlib

from telemetry.decode import require
from telemetry.optical import project, raster
from telemetry_ladder import optical


# A local reference from the sealed archive. Absent by default.
OLD_SHA = os.environ.get("OLD_PANEL_SHA256")
OLD_ID = 0xd6d0b980
EDGES = (tuple((x, 0) for x in range(1, 13)), tuple((x, 15) for x in range(1, 13)),
         tuple((0, y) for y in range(1, 13)), tuple((15, y) for y in range(1, 13)))
PHASES = {"violet": (1, "worker_before_violet"), "cyan": (2, "post_retention_before_cyan")}
EXACT = "all-9216-pixels"
SCOPE = optical.SCOPE | dict(boot_demonstrated=False, daif_at_exit_call=None)


def _fields(marker, code):
    require(type(code) is int and code >> 4 == PHASES[marker][0], "phase code and color disagree")
    daif = (code & 15) << 6
    require(marker != "cyan" or daif & 0xc0 == 0xc0, "cyan interrupt mask")
    return dict(code=code, border_daif=daif, sample_point=PHASES[marker][1])


def decode_grid(cells, expected):
    """Validate every pair and all four copies without repairing disagreements."""
    require(len(cells) == 16 and all(len(row) == 16 for row in cells), "incomplete grid")
    require(all(type(cells[y][x]) is int and cells[y][x] in (0, 1)
                for y in range(1, 15) for x in range(1, 15)), "invalid payload module")
    marker = cells[15][15]
    if marker not in PHASES:
        return optical.decode_grid(cells, expected)
    normalized = [list(row) for row in cells]
    words = []
    for edge in EDGES:
        bits = [cells[y][x] for x,y in edge]
        require(all(type(b) is int and b in (0, 1) for b in bits), "missing edge bit")
        word = 0
        for a,b in zip(bits[::2],bits[1::2]):
            require(a != b, "non-complementary pair")
            word = (word << 1) | a
        words.append(word)
        for x,y in edge:
            normalized[y][x] = marker
    require(len(set(words)) == 1, "edge disagreement")
    # The original decoder checks the locator, all remaining border cells,
    # the unmodified interior, its stage, trailer, CRC and expected build ID.
    return optical.decode_grid(normalized, expected) | _fields(marker, words[0])


def _png(data):
    """One static PNG, complete through IEND. Reject animated and trailing data."""
    require(data.startswith(b"\x89PNG\r\n\x1a\n"), "PNG signature")
    pos = 8
    pixels = False
    while pos + 12 <= len(data):
        n = int.from_bytes(data[pos:pos+4], "big")
        tag, end = data[pos+4:pos+8], pos+8+n
        require(end+4 <= len(data) and zlib.crc32(data[pos+4:end]) == int.from_bytes(data[end:end+4], "big"),
                "PNG chunk length or CRC")
        require((pos == 8) == (tag == b"IHDR") and tag not in (b"acTL", b"fcTL", b"fdAT"),
                "expected one static PNG")
        if tag == b"IEND":
            require(pixels and n == 0 and end+4 == len(data), "missing pixels or trailing PNG data")
            return
        pixels |= tag == b"IDAT"
        pos = end+4
    raise ValueError("missing PNG end")


def _input(path, expected, camera):
    kind = optical.profile(expected)
    path = Path(path)
    suffix = path.suffix.lower()
    require(0 < path.stat().st_size <= 64 << 20, "input size")
    data = path.read_bytes()
    digest = sha256(data).hexdigest()
    if suffix == ".bgrx":
        require(not camera and len(data) == 800*600*4, "ArmVirt BGRX size or mode")

        def sample(x, y):
            i = (y*800+x)*4
            return data[i:i+3][::-1]
        return (800, 600, sample), digest
    if suffix == ".png":
        _png(data)
    else:
        # A single archived camera original, pinned in full including the
        # trailer. No general JPEG input, trimming or end-marker recovery.
        require(camera and suffix in (".jpg", ".jpeg") and digest == OLD_SHA and
                expected == OLD_ID and kind == "panel-candidate", "unsupported input or calibration digest")
    image = raster(path)
    require(sha256(path.read_bytes()).hexdigest() == digest, "image changed while reading")
    return image, digest


def inspect(path, expected):
    """Only an exact centered 96x96 tile in an 800x600 ArmVirt frame."""
    require(optical.profile(expected) in ("panel-twin-vm", "ebs-ladder-vm"), "expected VM profile")
    (w,h,sample), digest = _input(path, expected, False)
    require((w,h) == (800,600), "expected ArmVirt screen")
    cells = optical.exact_grid(sample, 352, 252)
    return SCOPE | decode_grid(cells, expected) | dict(inspection=EXACT, sha256=digest)


def sequence(frames, expected):
    """Cross-check exact frames. No register at the EBS call is visible."""
    require(optical.profile(expected) in ("panel-twin-vm", "ebs-ladder-vm") and len(frames) == 4 and
            all(f.get("inspection") == EXACT and "sha256" in f for f in frames), "four exact VM frames required")
    result = optical.sequence(frames, expected)
    for frame, row in zip(frames, result["markers"]):
        row["sha256"] = frame["sha256"]
        if frame["marker"] in PHASES:
            fields = _fields(frame["marker"], frame.get("code"))
            require(all(frame.get(k) == v for k,v in fields.items()), "inconsistent phase sample")
            row.update(fields)
    require(frames[2]["border_daif"] == result["post"]["daif"], "cyan and orange DAIF disagree")
    return result | SCOPE | dict(worker_daif=frames[1]["border_daif"], post_retention_daif=frames[2]["border_daif"])


def _centers(w, h, sample, quad):
    pos = project(w,h,quad)
    a,b,c,d,e,f,g,k = quad
    require(c-a > abs(d-b) and e-g > abs(f-k) and f-d > abs(e-c) and k-b > abs(g-a),
            "rotated corners")
    seen = set()
    for y in range(16):
        for x in range(16):
            i,j = pos((x+.5)/16, (y+.5)/16)
            require(2 <= i < w-2 and 2 <= j < h-2, "center outside raster")
            points = {(u,v) for u in range(i-2,i+3) for v in range(j-2,j+3)}
            require(seen.isdisjoint(points), "overlapping center samples")
            seen.update(points)
            yield x,y,[tuple(sample(*pt)) for pt in points]


def _bit(pixels):
    if all(max(p) < 160 for p in pixels):
        return 0
    if all(min(p) > 220 for p in pixels):
        return 1
    return None


def _camera_grid(w, h, sample, quad, *, historical=False):
    """All 25 center pixels must agree. No nearest-color or majority vote."""
    grid = [[None]*16 for _ in range(16)]
    levels = [[], []]
    border = {}
    for x,y,pp in _centers(w,h,sample,quad):
        if x in (0,15) or y in (0,15):
            border[x,y] = pp
        else:
            bit = _bit(pp)
            require(bit is not None and (historical or all(max(p)-min(p) < 95 for p in pp)),
                    "mixed or uncertain payload")
            levels[bit].append(tuple(median(c) for c in zip(*pp)))
            grid[y][x] = bit
    require(min(map(len,levels)) >= 19, "missing black/white reference")
    black,white = [tuple(median(c) for c in zip(*group)) for group in levels]
    require(all(hi-lo >= 75 for lo,hi in zip(black,white)), "weak color reference")
    for (x,y),pp in border.items():
        if historical:
            # Reproduce only the previously measured green-only 5x5 control.
            # Its camera response cannot calibrate the other three colors.
            if x == y == 0:
                require(all(b-max(r,g)>25 for r,g,b in pp), "old locator")
                grid[y][x] = "origin"
            else:
                require(all(g-max(r,b)>30 for r,g,b in pp), "old green border")
                grid[y][x] = "green"
            continue
        bit = _bit(pp)
        if bit is not None and all(max(p)-min(p) < 48 for p in pp):
            ref = (black, white)[bit]
            require(all(abs(v-r) <= .20*(hi-lo) for p in pp for v,r,hi,lo in zip(p,ref,white,black)),
                    "mixed edge exposure")
            grid[y][x] = bit
        else:
            labels = {optical.chroma(p,black,white) for p in pp}
            require(len(labels) == 1, "mixed center colors")
            grid[y][x] = labels.pop()
    return grid


def diagnose(path, expected, quad):
    """Separate camera diagnostic for a static PNG or the single pinned old JPEG."""
    (w,h,sample), digest = _input(path, expected, True)
    old = Path(path).suffix.lower() in (".jpg", ".jpeg") and digest == OLD_SHA
    cells = _camera_grid(w,h,sample,quad,historical=old)
    return SCOPE | decode_grid(cells, expected) | dict(
        inspection="center-5x5-only", samples=6400, sha256=digest, quad=list(quad),
        historical_green_calibration=old, complete_sequence=False,
        scope="sampled centers only, edges and intervening exposures unobserved")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tile-id", required=True, type=lambda s:int(s,0))
    p.add_argument("--quad", nargs=8, type=float)
    names = ("pre", "violet", "cyan", "post")
    for name in (*names, "inspect", "diagnose"):
        p.add_argument("--"+name, type=Path)
    args = p.parse_args()
    files = [getattr(args,n) for n in names]
    try:
        if args.diagnose:
            require(args.quad and not args.inspect and not any(files), "camera mode requires just --diagnose and --quad")
            result = diagnose(args.diagnose, args.tile_id, args.quad)
        else:
            require(not args.quad, "--quad requires --diagnose")
            if args.inspect:
                require(not any(files), "choose single or complete mode")
                result = inspect(args.inspect, args.tile_id)
            else:
                require(all(files), "missing VM frame")
                result = sequence([inspect(f,args.tile_id) for f in files],args.tile_id)
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
