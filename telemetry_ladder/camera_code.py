"""Read-only, digest-bound center sampling of a single coded border.

Supply four outer corners in stored raster coordinates, clockwise from the
blue locator. No EXIF rotation, corner search, interpolation or label hint.
Only 48 complementary cells and the locator contribute to the border result.
The interior is checked separately. A readable code cannot establish when
the panel refreshed, prove an EBS result or identify the executing binary.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median

from telemetry.decode import record, require
from telemetry.optical import project, raster
from telemetry_ladder.phase import _png


SIDES = {
    "top": tuple((x,0) for x in range(1,13)),
    "bottom": tuple((x,15) for x in range(1,13)),
    "left": tuple((0,y) for y in range(1,13)),
    "right": tuple((15,y) for y in range(1,13)),
}
INTERIOR = tuple((x,y) for y in range(1,15) for x in range(1,15))


def _jpeg_end(raw):
    """Find the main JPEG end, skipping EXIF thumbnails and escaped scan bytes."""
    require(raw.startswith(b"\xff\xd8\xff"), "JPEG signature")
    pos, scan, started = 2, False, False
    while pos < len(raw):
        if scan:
            pos = raw.find(b"\xff",pos)
        require(0 <= pos < len(raw) and raw[pos] == 255, "missing JPEG marker")
        while pos < len(raw) and raw[pos] == 255:
            pos += 1
        require(pos < len(raw), "incomplete JPEG marker")
        marker = raw[pos]
        pos += 1
        if scan and (marker == 0 or 0xd0 <= marker <= 0xd7):
            continue
        if marker == 0xd9:
            require(started, "missing JPEG scan")
            return pos
        require(marker not in (0,1) and not 0xd0 <= marker <= 0xd8 and pos+2 <= len(raw),
                "unexpected JPEG marker")
        size = int.from_bytes(raw[pos:pos+2],"big")
        require(2 <= size <= len(raw)-pos, "invalid JPEG segment")
        pos += size
        scan = marker == 0xda
        started |= scan
    raise ValueError("missing JPEG end")


def _centers(w,h,quad):
    pos = project(w,h,quad)
    x0,y0,x1,y1,x2,y2,x3,y3 = quad
    require(x1-x0 > abs(y1-y0) and x2-x3 > abs(y2-y3) and
            y2-y1 > abs(x2-x1) and y3-y0 > abs(x3-x0), "rotated corners")
    result = {}
    seen = set()
    for y in range(16):
        for x in range(16):
            a,b = pos((x+.5)/16,(y+.5)/16)
            require(2 <= a < w-2 and 2 <= b < h-2, "sample outside raster")
            points = tuple((u,v) for v in range(b-2,b+3) for u in range(a-2,a+3))
            require(seen.isdisjoint(points), "overlapping center samples")
            seen.update(points)
            result[x,y] = points
    return result


def _measure(pixels):
    levels = [sum(p)/3 for p in pixels]
    midpoint = median(levels)
    return dict(center=midpoint, minimum=min(levels), maximum=max(levels),
                mad=median(abs(v-midpoint) for v in levels),
                rgb=tuple(median(c) for c in zip(*pixels)),
                floor=tuple(min(c) for c in zip(*pixels)),ceiling=tuple(max(c) for c in zip(*pixels)))


def _separate(cells, *, border):
    # Use only the largest gap between measured centers. A second plausible
    # split, weak separation or a single overlapping pixel rejects the group.
    # Code structure, CRC, and candidate identity never enter the split.
    levels = sorted(c["center"] for c in cells)
    gaps = sorted(((b-a,(a+b)/2) for a,b in zip(levels,levels[1:])),reverse=True)
    gap,cut = gaps[0]
    require(gap >= 64 and gap >= 3*gaps[1][0], "low contrast or ambiguous split")
    bits = [int(c["center"]>cut) for c in cells]
    dark,light = [[c for c,v in zip(cells,bits) if v==b] for b in (0,1)]
    require(min(len(dark),len(light)) >= (3 if border else 19), "insufficient light or dark cells")
    black,white = [median(c["center"] for c in group) for group in (dark,light)]
    delta = white-black
    require(delta >= 80, "low contrast")
    spread = max(c["maximum"]-c["minimum"] for c in cells)
    mad = max(c["mad"] for c in cells)
    require(spread <= .35*delta and mad <= .10*delta, "excess center dispersion")
    clearance = min(c["minimum"] for c in light)-max(c["maximum"] for c in dark)
    require(clearance >= max(48,.30*delta), "overlapping light and dark samples")
    # Require separation even on the weakest color channel. A color halo
    # can lift a dark module while each channel remains well below white.
    channel_gap = min(min(c["floor"][i] for c in light) - max(c["ceiling"][i] for c in dark)
                      for i in range(3))
    require(channel_gap >= 24, "weak color separation")
    for group,limit in ((dark,.35),(light,.20)):
        rgb = [median(c["rgb"][i] for c in group) for i in range(3)]
        require(max(rgb)-min(rgb) <= limit*delta, "color cast or mixed exposures")
    return bits,dict(black=round(black,2),white=round(white,2),contrast=round(delta,2),
                     split_gap=round(gap,2),next_gap=round(gaps[1][0],2),channel_gap=channel_gap,
                     pixel_gap=round(clearance,2),max_mad=round(mad,2),max_range=round(spread,2))


def _edge(cells):
    bits,stats = _separate(cells,border=True)
    require(all(a != b for a,b in zip(bits[::2],bits[1::2])), "non-complementary edge")
    word = "".join(map(str,bits[::2]))
    return dict(bits=word,centers="".join(map(str,bits)),**stats)


def _payload(cells):
    bits,stats = _separate(cells,border=False)
    # Both transition codes carry a stage-1 interior. Use the original
    # record() convention for that payload. This adapter does not claim
    # that any of the eleven unsampled border colors have been verified.
    grid = [["pre"]*16 for _ in range(16)]
    grid[0][0] = "origin"
    for (x,y),bit in zip(INTERIOR,bits,strict=True):
        grid[y][x] = bit
    fields = record(grid)
    return dict(candidate=hex(fields["tile_id"]),payload=fields,payload_status="stage1_crc_ok",
                payload_metrics=stats)


def _locator(blue):
    require(all(b-max(r,g)>25 and g-r>25 and b-r>=80 for r,g,b in blue),
            "missing or uncertain blue locator")
    require(all(max(ch)-min(ch)<=64 for ch in zip(*blue)), "unstable blue locator")


def _read(w,h,sample,quad):
    coords = _centers(w,h,quad)

    def pixels(point):
        return [tuple(sample(*p)) for p in coords[point]]

    blue = pixels((0,0))
    _locator(blue)
    edges = {}
    for name,points in SIDES.items():
        try:
            edges[name] = _edge([_measure(pixels(p)) for p in points])
        except ValueError as exc:
            raise ValueError(name+" edge "+str(exc)) from exc
    words = {s["bits"] for s in edges.values()}
    require(len(words) == 1, "four sides disagree")
    code = int(words.pop(),2)
    phase,daif = code >> 4, (code & 15) << 6
    require(phase in (1,2), "unknown phase")
    require(phase != 2 or daif & 0xc0 == 0xc0, "inconsistent cyan I/F")
    result = dict(phase="violet" if phase==1 else "cyan",code=code,border_daif=daif,
                  sample_point="worker_before_violet" if phase==1 else "post_retention_before_cyan",
                  edges=edges,locator_rgb=[median(c) for c in zip(*blue)],
                  scope="independent 5x5 centers only, 11 color cells and module edges unobserved",
                  inspection="camera-border-only",complete_sequence=False,daif_at_exit_call=None,
                  physical_ebs="UNRESOLVED",physical_handoff="HOLD",boot_demonstrated=False)
    try:
        result.update(_payload([_measure(pixels(p)) for p in INTERIOR]))
    except ValueError as exc:
        result.update(candidate="unknown",payload=None,payload_status="unresolved",payload_error=str(exc))
    return result


def _input(path, digest):
    """Require the full original file digest before decoding even a single pixel."""
    require(isinstance(digest,str) and re.fullmatch(r"[0-9a-fA-F]{64}",digest), "full SHA-256 required")
    path = Path(path)
    require(path.is_file() and 0 < path.stat().st_size <= 64 << 20, "input size or type")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest.lower(), "original SHA-256 mismatch")
    suffix = path.suffix.lower()
    trailer = 0
    if suffix == ".png":
        _png(raw)
    else:
        require(suffix in (".jpg",".jpeg"), "expected PNG or JPEG")
        trailer = len(raw)-_jpeg_end(raw)
    w,h,sample = raster(path)
    require(path.read_bytes() == raw, "original changed during sampling")
    return (w,h,sample), digest.lower(), trailer


def inspect(path, digest, quad):
    """Require the full original file digest before decoding even a single pixel."""
    (w,h,sample), digest, trailer = _input(path, digest)
    return _read(w,h,sample,quad) | dict(sha256=digest,quad=list(quad),
                                          raster_size=[w,h],jpeg_trailer_bytes=trailer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file",type=Path)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--quad",nargs=8,type=float,required=True)
    args = parser.parse_args()
    try:
        result = inspect(args.file,args.sha256,args.quad)
    except (ValueError,OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
