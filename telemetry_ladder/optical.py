"""Offline ladder reader. A border identifies a visual marker, never EBS status.

Supply the independently reviewed candidate ID. Full mode requires green,
violet, cyan and orange in that order. --inspect reads only one marker.
Coordinates are in the stored raster, with no EXIF rotation or corner search.
"""
import argparse
import json
from pathlib import Path
from statistics import median

from telemetry.optical import project, raster
from telemetry.decode import pair, record, require


COLORS = ("green", "violet", "cyan", "orange")
PALETTE = {"origin": (0, 128, 255), "green": (0, 255, 64), "violet": (176, 0, 255),
           "cyan": (0, 255, 255), "orange": (255, 64, 0)}
EXACT = {rgb: key for key, rgb in PALETTE.items()} | {(0, 0, 0): 0, (255, 255, 255): 1}
SCOPE = dict(scope="optical markers only", physical_handoff="HOLD",
             physical_ebs="NOT_INDEPENDENTLY_VERIFIED")


def profile(expected):
    require(type(expected) is int and expected >> 28 in (1, 4, 13), "unexpected candidate profile")
    return {1: "ebs-ladder-vm", 4: "panel-twin-vm", 13: "panel-candidate"}[expected >> 28]


def decode_grid(cells, expected):
    """Check all 256 modules, including the origin. Interpret the marker separately."""
    kind = profile(expected)
    require(len(cells) == 16 and all(len(row) == 16 for row in cells), "incomplete grid")
    marker = cells[0][1]
    require(marker in COLORS, "missing marker")
    # Only the final rewrite has a stage-2 header and trailer. Keep all
    # interior bits intact for the original CRC, trailer and register decoder.
    phase = "post" if marker == "orange" else "pre"
    grid = [list(row) for row in cells]
    for y in range(16):
        for x in range(16):
            if x == y == 0:
                require(grid[y][x] == "origin", "wrong locator")
            elif x in (0, 15) or y in (0, 15):
                require(grid[y][x] == marker, "mixed border")
                grid[y][x] = phase
    payload = record(grid)
    require(payload["tile_id"] == expected, "wrong candidate label")
    return dict(marker=marker, locator="blue@0,0", profile=kind, payload_source=phase, **{phase: payload})


def exact_grid(sample, left, top):
    """Check every pixel of the 96x96 lossless tile, including interrupted rows."""
    grid = []
    for y in range(16):
        row = []
        for x in range(16):
            a, b = left+6*x, top+6*y
            rgb = tuple(sample(a, b))
            require(rgb in EXACT, "unknown raster color")
            for j in range(b, b+6):
                for i in range(a, a+6):
                    require(tuple(sample(i, j)) == rgb, "partial module")
            row.append(EXACT[rgb])
        grid.append(row)
    return grid


def chroma(rgb, black=(0,0,0), white=(255,255,255)):
    floor = min(rgb)
    span = max(rgb) - floor
    require(span >= 48, "insufficient border chroma")
    # Hue alone aliases a green/violet exposure blend to cyan. Also require
    # each channel to match the palette on the tile's own black/white scale.
    # Keep the original hue rejection, including the gaps between colors.
    require(all(hi-lo >= 75 for lo,hi in zip(black,white)), "weak color reference")
    relative = [(v-lo)/(hi-lo) for v,lo,hi in zip(rgb,black,white)]
    hits = [name for name, color in PALETTE.items()
            if max(abs((v-floor)/span - c/255) for v,c in zip(rgb, color)) <= 0.20
            and max(abs(v-c/255) for v,c in zip(relative,color)) <= 0.20]
    require(len(hits) == 1, "uncertain border color")
    return hits[0]


def sampled_grid(w, h, sample, quad):
    pos = project(w, h, quad)
    x0,y0,x1,y1,x2,y2,x3,y3 = quad
    require(x1-x0 > abs(y1-y0) and x2-x3 > abs(y2-y3) and
            y2-y1 > abs(x2-x1) and y3-y0 > abs(x3-x0), "rotated corners")
    grid = [[None]*16 for _ in range(16)]
    levels, payload, border = {}, {}, {}
    for y in range(16):
        for x in range(16):
            pts = {pos((x+i)/16, (y+j)/16) for i in (.29,.50,.71) for j in (.29,.50,.71)}
            require(len(pts) >= 4, "undersampled module")
            # The first 17 stores of either border update only touch the
            # first pixel row. Probe each exposed outer edge as well.
            if x in (0,15):
                pts.add(pos((x+(.14 if x == 0 else .86))/16,(y+.5)/16))
            if y in (0,15):
                pts.add(pos((x+.5)/16,(y+(.14 if y == 0 else .86))/16))
            pixels = [tuple(sample(*p)) for p in pts]
            if x in (0,15) or y in (0,15):
                border[x,y] = pixels
            else:
                require(all(max(p)-min(p) < 95 for p in pixels), "non-gray payload")
                levels[x,y] = [sum(p)/3 for p in pixels]
                payload[x,y] = tuple(median(c) for c in zip(*pixels))
    ordered = sorted(median(values) for values in levels.values())
    low, high = ordered[18], ordered[-19]
    require(high-low >= 75, "low contrast")
    threshold = (low+high)/2
    for (x,y), values in levels.items():
        require(all(abs(v-threshold) >= .12*(high-low) for v in values), "uncertain module")
        bits = {int(v > threshold) for v in values}
        require(len(bits) == 1, "mixed payload module")
        grid[y][x] = bits.pop()
    # Give every payload module the same weight, regardless of perspective.
    refs = []
    for bit in (0,1):
        modules = [rgb for (x,y),rgb in payload.items() if grid[y][x] == bit]
        require(len(modules) >= 19, "missing black/white reference")
        refs.append(tuple(median(c) for c in zip(*modules)))
    for (x,y),pixels in border.items():
        labels = {chroma(p,*refs) for p in pixels}
        require(len(labels) == 1, "mixed module color")
        grid[y][x] = labels.pop()
    return grid


def rectangle(left, top, width=96, height=96):
    return (left, top, left+width, top, left+width, top+height, left, top+height)


def inspect(path, expected, *, quad=None, crop=None):
    """Explicitly locate the tile, or accept a centered lossless capture."""
    profile(expected)
    path = Path(path)
    require(quad is None or crop is None, "choose crop or corners")
    suffix = path.suffix.lower()
    if suffix == ".bgrx":
        w,h = 800,600
        require(path.stat().st_size == w*h*4, "ArmVirt BGRX size")
        rgb = path.read_bytes()
        require(len(rgb) == w*h*4, "ArmVirt BGRX truncated")

        def sample(x,y):
            i = (y*w+x)*4
            return rgb[i:i+3][::-1]
    else:
        require(suffix in (".png", ".ppm", ".jpg", ".jpeg"), "unsupported format")
        if suffix in (".jpg",".jpeg",".png"):
            with path.open("rb") as stream:
                magic = stream.read(8)
                if suffix == ".png":
                    require(magic == b"\x89PNG\r\n\x1a\n", "PNG signature")
                else:
                    require(magic.startswith(b"\xff\xd8\xff"), "JPEG signature")
                    stream.seek(-2, 2)
                    require(stream.read(2) == b"\xff\xd9", "truncated or appended JPEG")
        w,h,sample = raster(path)
    if crop is not None:
        require(len(crop) == 4, "expected x y width height")
        quad = rectangle(*crop)
    if quad is None:
        require((w,h) in ((800,600),(3392,2400),(96,96)), "supply crop or corners")
        quad = rectangle((w-96)//2, (h-96)//2)
    project(w,h,quad)
    left,top = map(int, quad[:2])
    one_to_one = tuple(quad) == rectangle(left, top)
    if suffix not in (".jpg", ".jpeg") and one_to_one:
        cells, mode = exact_grid(sample,left,top), "all-9216-pixels"
    else:
        require(suffix != ".bgrx", "unaligned ArmVirt tile")
        cells, mode = sampled_grid(w,h,sample,quad), "sampled-256-modules"
    return SCOPE | decode_grid(cells, expected) | dict(inspection=mode)


def sequence(frames, expected):
    """Validate four observed markers, without inferring what occurred between them."""
    kind = profile(expected)
    require(tuple(f["marker"] for f in frames) == COLORS, "incomplete or out-of-order ladder")
    for frame in frames:
        phase = "post" if frame["marker"] == "orange" else "pre"
        require(frame["profile"] == kind and frame["payload_source"] == phase and
                ("pre" in frame) != ("post" in frame) and phase in frame,
                "wrong payload source")
    pre = frames[0]["pre"]
    require(all(frame["pre"] == pre for frame in frames[1:3]), "stage-1 payload drift")
    result = pair(pre, frames[3]["post"], expected)
    return result | SCOPE | dict(profile=kind, markers=[
        {key: f[key] for key in ("marker", "locator", "inspection", "payload_source")} for f in frames])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tile-id", type=lambda text: int(text,0), required=True)
    names = ("inspect","pre","violet","cyan","post")
    for name in names:
        parser.add_argument("--"+name, type=Path)
        prefix = "--" if name=="inspect" else "--"+name+"-"
        group = parser.add_mutually_exclusive_group()
        group.add_argument(prefix+"quad", nargs=8, type=float)
        group.add_argument(prefix+"crop", nargs=4, type=int)
    args = vars(parser.parse_args())
    try:
        frames = []
        for name in names:
            prefix = "" if name=="inspect" else name+"_"
            quad, crop = args[prefix+"quad"], args[prefix+"crop"]
            if args[name] is None:
                require(quad is None and crop is None, "coordinates without frame")
                continue
            require((name=="inspect") == bool(args["inspect"]), "choose single or complete mode")
            frames.append(inspect(args[name], args["tile_id"], quad=quad, crop=crop))
        result = frames[0] if args["inspect"] else sequence(frames,args["tile_id"])
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
