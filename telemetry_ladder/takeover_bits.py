"""Check one complete OS-entry profile photo or replay a local two-photo archive.

Use --sha256 for the original photo, or for SHA256SUMS in --trial-dir mode.
Supply the four outer corners TL TR BR BL in stored raster coordinates.
Provide --tile-id from a separate build review for candidate comparisons.
Exit 0 requires a calibrated reading. Exit 3 retains consistent binary data
when the original color calibration refuses the frame. Exit 2 means reject.
No photo authorizes a handoff, establishes timing, or verifies a boot.
"""
import argparse
from binascii import crc_hqx
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from telemetry.decode import pair, require
from telemetry_ladder import camera_code as cc, optical, takeover

SHIFTS = ((0, 0), (-3, -3), (3, 3), (-3, 3), (3, -3))
LIMITS = dict(physical_ebs="UNRESOLVED", physical_handoff="HOLD",
              complete_sequence=False, boot_demonstrated=False, daif_at_exit_call=None)
FORMAT = "takeover-binary-diagnostic"


def _measure(centers):
    """Use the original split and guards for every strip and the full payload."""
    cc._locator(centers[0, 0])
    edges = {name: cc._edge([cc._measure(centers[p]) for p in side])
             for name, side in cc.SIDES.items()}
    require(len({s["bits"] for s in edges.values()}) == 1, "four sides disagree")
    values = [cc._measure(centers[p]) for p in cc.INTERIOR]
    bits, stats = cc._separate(values, border=False)
    refs = [[median(v["rgb"][i] for v, b in zip(values, bits) if b == group)
             for i in range(3)] for group in (0, 1)]
    cells = dict(zip(cc.INTERIOR, bits, strict=True))
    for name, side in cc.SIDES.items():
        cells.update(zip(side, map(int, edges[name]["centers"]), strict=True))
    # Reject a colored module used as a monochrome bit even if its mean
    # happens to fall in the selected dark or light group.
    for point in cells:
        rgb = [median(ch) for ch in zip(*centers[point])]
        require(max(rgb)-min(rgb) < 95, "colored binary center")
    inner = "".join(str(cells[x, y] ^ ((x+y) & 1)) for x, y in cc.INTERIOR)
    raw = int(inner[:-4], 2).to_bytes(24, "big")
    require(crc_hqx(raw[:22], 0xffff) == int.from_bytes(raw[22:], "big"), "record CRC")
    require((raw[0] >> 4, inner[-4:]) in ((12, "1001"), (13, "0110")), "stage or trailer")
    meta = dict(edges=edges, payload_metrics=stats, reference_rgb=refs, crc16=raw[22:].hex())
    return cells, raw, inner[-4:], meta


def _fixed_centers(w, h, quad, coords):
    # Replay the archive's separately rounded rectilinear coordinates. For a
    # perspective view, stay on the original projective center of each cell.
    x0, y0, x1, y1, x2, y2, x3, y3 = quad
    rect = x0 == x3 and y0 == y1 and x1 == x2 and y2 == y3
    points = {}
    # A skewed quadrilateral can have disjoint center squares that still
    # straddle a cell boundary. Check all four extremes against each cell.
    # Grid vertices can lie exactly on the exclusive raster boundary.
    project = cc.project(w+1, h+1, quad)
    vertices = [[project(x/16, y/16) for x in range(17)] for y in range(17)]
    for (x, y), window in coords.items():
        if rect:
            u = round(x0 + (x1-x0)*(x+0.5)/16)
            v = round(y0 + (y3-y0)*(y+0.5)/16)
        else:
            u, v = window[len(window)//2]
        require(7 <= u < w-7 and 7 <= v < h-7, "wide window outside raster")
        cell = (vertices[y][x], vertices[y][x+1], vertices[y+1][x+1], vertices[y+1][x])
        for (a, b), (c, d) in zip(cell, cell[1:]+cell[:1]):
            require(all((c-a)*(j-b) > (d-b)*(i-a)
                        for i in (u-7, u+7) for j in (v-7, v+7)), "wide window crosses cell edge")
        points[x, y] = (u, v)
    return points


def _fixed(sample, points, cells, marker, dx, dy):
    """All 244 binary cells must agree with fixed thresholds at every sample."""
    low, high = 0, 255
    for point, (x, y) in points.items():
        pixels = [tuple(sample(x+dx+i, y+dy+j)) for j in range(-4, 5) for i in range(-4, 5)]
        if point == (0, 0):
            cc._locator(pixels)
            require(all(b > g+30 and g > r+80 for r, g, b in pixels), "wide locator")
        elif point not in cells:
            rgb = tuple(median(ch) for ch in zip(*pixels))
            require(optical.chroma(rgb) == marker, "wide absolute RGB disagreement")
        else:
            gray = [sum(p)/3 for p in pixels]
            if max(gray) < 200:
                low = max(low, max(gray))
                observed = 0
            else:
                require(min(gray) > 230, "ambiguous wide binary sample")
                high = min(high, min(gray))
                observed = 1
            require(observed == cells[point], "wide binary disagreement")
    require(high-low >= 45, "weak wide separation")
    return dict(shift=[dx, dy], dark_max=round(low, 2), white_min=round(high, 2))


def _read(w, h, sample, quad):
    coords = cc._centers(w, h, quad)
    points = _fixed_centers(w, h, quad, coords)
    centers = {p: [tuple(sample(*v)) for v in window] for p, window in coords.items()}
    cells, raw, trailer, metrics = _measure(centers)
    # Separate the recorded raw RGB values from the original contrast-calibrated
    # reading. Never infer an absent colored cell from the code prefix.
    corners = {p: block for p, block in centers.items() if p != (0, 0) and p not in cells}
    labels = {optical.chroma(pixel) for block in corners.values() for pixel in block}
    require(len(corners) == 11 and len(labels) == 1, "mixed absolute RGB markers")
    marker = labels.pop()
    require(marker in ("cyan", "orange", "violet"), "unsupported coded marker")
    observed = dict(cells)
    observed[0, 0] = "origin"
    observed.update(dict.fromkeys(corners, marker))
    grid = [[observed[x, y] for x in range(16)] for y in range(16)]
    record = takeover.decode_grid(grid, int.from_bytes(raw[18:22], "little"))
    checks = [_fixed(sample, points, cells, marker, *shift) for shift in SHIFTS]

    # A disagreement unrelated to the known calibration limitation is fatal.
    try:
        full = takeover._sample(w, h, sample, quad)
    except ValueError as exc:
        if str(exc) != "uncertain border color":
            raise
        calibrated = dict(accepted=False, error=str(exc))
    else:
        require(all(full[k] == v for k, v in record.items()), "calibrated reading disagrees")
        calibrated = dict(accepted=True)
    return LIMITS | dict(
        format=FORMAT, status="CALIBRATED" if calibrated["accepted"] else "BINARY_ONLY",
        scope="One static raster. Five shifted windows test one exposure. Module edges unobserved.",
        calibrated_reader=calibrated, absolute_rgb=dict(marker=marker, cells=11, pixels_per_cell=25),
        original_5x5=metrics, fixed_9x9=checks, raw=raw.hex(), trailer=trailer,
        crc16=metrics["crc16"], crc_coverage="interior bytes 0..21 only", decoded=record)


def inspect(path, digest, quad, *, expected=None):
    """Decode before checking an independently supplied build ID."""
    (w, h, sample), digest, tail = cc._input(path, digest)
    require(tail == 0, "unexpected JPEG trailer")
    result = _read(w, h, sample, quad)
    record = result["decoded"]
    label = record[record["payload_source"]]["tile_id"]
    if expected is not None:
        optical.profile(expected)
        require(label == expected, "wrong candidate label")
    require(sha256(Path(path).read_bytes()).hexdigest() == digest, "file changed")
    return result | dict(sha256=digest, quad=list(quad), raster_size=[w, h],
                         candidate=hex(label), label_checked=expected is not None)

def _archive(path, digest):
    """Read only the two offline reports and bind the camera hashes.

    Never run archived scripts, open device records or follow filenames from
    a receipt. The manifest digest comes from outside the archive.
    """
    def fixed(name, limit):
        p = path/name
        require(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= limit,
                "invalid local archive member")
        return p.read_bytes()

    raw = fixed("SHA256SUMS", 65536)
    require(sha256(raw).hexdigest() == digest.lower(), "manifest digest mismatch")
    hashes = {}
    for row in raw.decode("ascii").splitlines():
        sha, name = row.split("  ", 1)
        require(name not in hashes, "duplicate manifest member")
        hashes[name] = sha

    def receipt(name):
        data = fixed(name, 1 << 20)
        require(sha256(data).hexdigest() == hashes[name], "receipt digest mismatch")
        return json.loads(data)

    return hashes, receipt("frames.json"), receipt("result.json")


def _compare(r, archived, win):
    """Check every recovered bit against both previously recorded readouts."""
    for key in ("quad", "raster_size", "calibrated_reader", "original_5x5", "decoded"):
        require(r[key] == archived[key], "archived " + key + " disagrees")
    words = [edge["bits"] for edge in r["original_5x5"]["edges"].values()]
    for shift, old in zip(r["fixed_9x9"], archived["raw_rgb_9x9"]["samples"], strict=True):
        fields = shift | dict(points=81*256, edges=words, raw=r["raw"], trailer=r["trailer"],
                              crc16=r["crc16"], record=r["decoded"])
        require(all(old[k] == value for k, value in fields.items()), "archived window disagrees")
    fields = dict(sha256=r["sha256"], edges=words, marker=r["absolute_rgb"]["marker"],
                  payload=r["raw"], trailer=r["trailer"], crc=r["crc16"])
    require(all(win[k] == value for k, value in fields.items()), "Windows record disagrees")


def replay(path, digest, expected):
    """Compare two stills to the camera and Windows results retained locally."""
    path = Path(path)
    require(optical.profile(expected) == "panel-candidate", "expected reviewed board label")
    hashes, frames, result = _archive(path, digest)
    photos = frames["files"]
    windows = result["evidence"]["windows_independent"]
    require(len(photos) == len(windows) == 2, "two original stills required")
    inspected = {}
    for filename, marker in (("cyan.jpg", "cyan"), ("final.jpg", "orange")):
        photo = next(f for f in photos if f["source"]["file"] == filename)
        previous = next(f for f in windows if f["file"] == filename)
        p = path/filename
        require(not p.is_symlink() and photo["source"]["sha256"] == hashes[filename]
                and p.stat().st_size == photo["source"]["bytes"], "original photo changed")
        r = inspect(p, hashes[filename], photo["quad"], expected=expected)
        require(r["decoded"]["marker"] == marker, "wrong border")
        _compare(r, photo, previous)
        inspected[marker] = r

    cyan, orange = (inspected[k]["decoded"] for k in ("cyan", "orange"))
    payload = pair(cyan["pre"], orange["post"], expected)
    require(payload == frames["payload_pair"] and int(result["label"], 0) == expected,
            "archived payload pair disagrees")
    require(cyan["border_daif"] == orange["post"]["daif"] == frames["retained_daif"]
            and orange["return_daif"] == frames["return_daif"], "DAIF mismatch")
    full = all(r["calibrated_reader"]["accepted"] for r in inspected.values())
    require(frames["calibrated_pass"] is full and frames["fixed_center_crosscheck"] is True
            and frames["daif_at_exit_call"] is None and frames["complete_video_checked"] is False,
            "archive scope mismatch")
    return LIMITS | dict(
        format=FORMAT, status="CALIBRATED" if full else "BINARY_ONLY", calibrated_pass=full,
        scope="Two static camera files compared to archived optical and Windows records only.",
        archive_sha256=digest.lower(), archive_records_match=True, frames=inspected,
        payload_pair=payload, return_daif=orange["return_daif"], retained_daif=cyan["border_daif"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("photo", type=Path, nargs="?")
    mode.add_argument("--trial-dir", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--quad", nargs=8, type=float)
    parser.add_argument("--tile-id", type=lambda s: int(s, 0))
    args = parser.parse_args(argv)
    try:
        if args.trial_dir:
            require(args.tile_id is not None and args.quad is None,
                    "trial mode requires --tile-id, using corners from the archive")
            result = replay(args.trial_dir, args.sha256, args.tile_id)
        else:
            require(args.quad, "provide --quad")
            result = inspect(args.photo, args.sha256, args.quad, expected=args.tile_id)
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as exc:
        parser.error(str(exc) or "incomplete optical archive")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "CALIBRATED" else 3


if __name__ == "__main__":
    raise SystemExit(main())
