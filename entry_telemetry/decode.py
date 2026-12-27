"""Read the yellow bootstrap marker from a declared XNU entry test.

--inspect requires a lossless 800x600 ArmVirt screen or a bare 96x96 tile.
--camera requires an original still, its external SHA-256 and TL TR BR BL
outer corners in stored raster coordinates. A photo cannot enter exact mode
through --camera. The label must come from an independent candidate review.
Exit 2 rejects invalid data. Exit 3 preserves uncalibrated camera bits only.
"""
import argparse
from binascii import crc_hqx
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from entry_telemetry import placement
from telemetry.decode import require
from telemetry.optical import raster
from telemetry_ladder import camera_code as cc, phase, takeover_bits as checks


RGB = {(0, 128, 255): "origin", (255, 255, 0): "yellow", (0, 0, 0): 0, (255, 255, 255): 1}
TILE = (96, 96)
SCREEN = (800, 600)
TABLE_BYTES = 34 * 4096
PA_LIMIT = 1 << 39
LIMITS = dict(boot_demonstrated=False, physical_handoff="HOLD", physical_ebs="UNRESOLVED",
              execution_independently_verified=False, complete_sequence=False)


def profile(label):
    require(type(label) is int and (label >> 28) in (0x5, 0xb)
            and (label & 0xfffffff) != 0, "invalid entry label")
    return "armvirt-candidate" if label >> 28 == 5 else "board-candidate"


def decode_grid(grid, expected):
    """Validate the entire grid. The border and trailer lie outside the CRC."""
    target = profile(expected)
    require(len(grid) == 16 and all(len(r) == 16 for r in grid), "incomplete grid")
    inner = 0
    for y, row in enumerate(grid):
        for x, cell in enumerate(row):
            if x == y == 0:
                require(cell == "origin", "missing blue locator")
            elif x in (0, 15) or y in (0, 15):
                require(cell == "yellow", "incomplete yellow border")
            else:
                require(type(cell) is int and cell in (0, 1), "invalid binary cell")
                inner = (inner << 1) | (cell ^ ((x+y) & 1))
    require(inner & 15 == 3, "wrong entry trailer")
    data = (inner >> 4).to_bytes(24, "big")
    require(data[0] >> 4 == 0xe, "wrong entry header")
    require(crc_hqx(data[:22], 0xffff) == int.from_bytes(data[22:], "big"), "entry CRC")
    label = int.from_bytes(data[18:22], "little")
    require(label == expected, "wrong entry label")
    daif = (data[0] & 15) << 6
    mpidr = int.from_bytes(data[1:6], "little")
    hz = int.from_bytes(data[6:10], "little")
    tables = int.from_bytes(data[10:18], "little")
    require(daif == 0x3c0, f"entry DAIF guard failed ({daif:#x})")
    # Mirror the two runtime profiles in m1/entry_log/bootstrap.inc.
    require(mpidr == 0x80000000, f"entry MPIDR guard failed ({mpidr:#x})")
    expected_hz = 62_500_000 if target == "armvirt-candidate" else 19_200_000
    require(hz == expected_hz, f"entry CNTFRQ guard failed ({hz})")
    require(tables > 0 and tables % 4096 == 0 and tables + TABLE_BYTES <= PA_LIMIT,
            f"entry x25 span guard failed ({tables:#x})")
    record = dict(daif=daif, mpidr=mpidr, hz=hz,
                  bootstrap_pagetables=tables, tile_id=label)
    return LIMITS | dict(format="xnu-bootstrap-marker", marker="yellow", profile=target,
                         entry=record, raw=data.hex(), crc16=data[22:].hex(), trailer="0011",
                         crc_coverage="payload bytes 0..21 only")


def _exact_grid(sample, left, top):
    grid = []
    for y in range(16):
        row = []
        for x in range(16):
            a, b = left + 6*x, top + 6*y
            color = tuple(sample(a, b))
            require(color in RGB, "unknown entry color")
            for j in range(b, b+6):
                for i in range(a, a+6):
                    require(tuple(sample(i, j)) == color, "partial entry module")
            row.append(RGB[color])
        grid.append(row)
    return grid


def _raw(data, layout):
    require(layout in ("bgrx", "rgbx", "rgb"), "declare pixel layout")
    stride = len(layout)
    size = SCREEN if layout == "bgrx" and len(data) == 800*600*4 else TILE
    w, h = size
    require(len(data) == w*h*stride, "invalid raw raster size")

    def sample(x, y):
        offset = (y*w+x) * stride
        triplet = data[offset:offset+3]
        return triplet[::-1] if layout == "bgrx" else triplet

    return w, h, sample


def inspect(path, expected, *, digest=None, layout=None):
    """All 9,216 tile pixels must match. Reserved X bytes are never color data."""
    target = profile(expected)
    path = Path(path)
    require(path.is_file() and 0 < path.stat().st_size <= (64 << 20), "entry input size")
    data = path.read_bytes()
    observed = sha256(data).hexdigest()
    if digest is not None:
        require(isinstance(digest, str) and observed == digest.lower(), "frame digest mismatch")
    suffix = path.suffix.lower()
    if suffix == ".png":
        require(layout is None, "raw layout cannot be used with PNG")
        phase._png(data)
        require(data[24:26] in (b"\x08\x02", b"\x08\x06"), "need 8-bit RGB or RGBA PNG")
        w, h, sample = raster(path)
        require(path.read_bytes() == data, "PNG changed during decoding")
        require((w, h) in (SCREEN, TILE), "unexpected PNG dimensions")
        layout = "png"
    else:
        if suffix in (".bgrx", ".rgbx", ".rgb"):
            require(layout is None or layout == suffix[1:], "pixel layout conflicts with extension")
            layout = suffix[1:]
        else:
            require(suffix in (".bin", ".raw") and layout, "unknown exact format or layout")
        w, h, sample = _raw(data, layout)
    screen = (w, h) == SCREEN
    require(not screen or target == "armvirt-candidate", "ArmVirt screen needs a VM label")
    x, y = (w-96)//2, (h-96)//2
    report = decode_grid(_exact_grid(sample, x, y), expected)
    return report | dict(source="armvirt-screen-layout" if screen else "standalone-tile",
                         inspection="all-9216-rgb-pixels", status="EXACT", layout=layout,
                         sha256=observed, externally_pinned=digest is not None,
                         raster_size=[w, h], rectangle=[x, y, 96, 96],
                         scope="One exact tile. Other pixels, execution and frame timing unverified.")


def _yellow(rgb, black, white):
    # Match both hue and per-channel values on the measured black/white scale.
    # This profile adds yellow locally without changing the older palettes.
    floor = min(rgb)
    span = max(rgb) - floor
    return (span >= 48 and all(hi-lo >= 75 for lo, hi in zip(black, white))
            and all(abs((value-floor)/span - wanted) <= 0.20
                    and abs((value-lo)/(hi-lo) - wanted) <= 0.20
                    for value, lo, hi, wanted in zip(rgb, black, white, (1, 1, 0))))


def _sample(w, h, sample, quad):
    """Separate uncalibrated yellow centers from a calibrated color result."""
    coords = cc._centers(w, h, quad)
    points = checks._fixed_centers(w, h, quad, coords)
    samples = {p: [tuple(sample(*v)) for v in block] for p, block in coords.items()}
    cc._locator(samples[0, 0])
    measured = [cc._measure(samples[p]) for p in cc.INTERIOR]
    bits, metrics = cc._separate(measured, border=False)
    cells = dict(zip(cc.INTERIOR, bits, strict=True))
    refs = [[median(v["rgb"][i] for v, b in zip(measured, bits) if b == bit)
             for i in range(3)] for bit in (0, 1)]
    grid = [[None]*16 for _ in range(16)]
    calibrated = True
    for (x, y), block in samples.items():
        if x == y == 0:
            grid[y][x] = "origin"
        elif (x, y) in cells:
            rgb = [median(ch) for ch in zip(*block)]
            require(max(rgb)-min(rgb) < 95, "non-gray payload module")
            grid[y][x] = cells[x, y]
        else:
            require(all(_yellow(p, (0,)*3, (255,)*3) for p in block), "uncertain raw yellow")
            calibrated &= all(_yellow(p, *refs) for p in block)
            grid[y][x] = "yellow"

    # Fixed thresholds must agree with the independent 5x5 separation for
    # every sampled pixel. Offsets are sensitivity checks within one photo.
    low, high = 0, 255
    for (x, y), (u, v) in points.items():
        for dx, dy in checks.SHIFTS:
            pixels = [tuple(sample(u+dx+i, v+dy+j)) for j in range(-4, 5) for i in range(-4, 5)]
            if x == y == 0:
                cc._locator(pixels)
                require(all(b > g+30 and g > r+80 for r, g, b in pixels), "wide blue locator")
            elif grid[y][x] == "yellow":
                require(all(_yellow(p, (0,)*3, (255,)*3) for p in pixels), "inconsistent wide yellow")
                calibrated &= all(_yellow(p, *refs) for p in pixels)
            else:
                require(all(max(p)-min(p) < 95 for p in pixels), "colored wide payload sample")
                levels = [sum(p)/3 for p in pixels]
                if grid[y][x]:
                    require(min(levels) > 230, "inconsistent light module")
                    high = min(high, min(levels))
                else:
                    require(max(levels) < 200, "inconsistent dark module")
                    low = max(low, max(levels))
    require(high-low >= 45, "weak wide separation")
    return grid, dict(calibrated=calibrated, reference_rgb=refs, payload_metrics=metrics,
                      wide_dark_max=round(low, 2), wide_light_min=round(high, 2),
                      wide_offsets=[list(s) for s in checks.SHIFTS])


def camera(path, digest, quad, *, expected):
    """Only a photographed board profile is eligible for this inspection mode."""
    require(profile(expected) == "board-candidate", "static board photo needs a board label")
    (w, h, sample), digest, tail = cc._input(path, digest)
    require(tail == 0, "unexpected JPEG trailer")
    grid, metrics = _sample(w, h, sample, quad)
    report = decode_grid(grid, expected)
    require(sha256(Path(path).read_bytes()).hexdigest() == digest, "camera file changed")
    calibrated = metrics["calibrated"]
    return report | dict(
        source="static-camera-layout", inspection="sampled-centers-only",
        exact_rgb_observed=False, camera_origin_verified=False,
        status="CALIBRATED" if calibrated else "BINARY_ONLY",
        calibration_error=None if calibrated else "uncertain relative yellow",
        measurements=metrics, sha256=digest, externally_pinned=True, raster_size=[w, h],
        quad=list(quad), scope="One still. Only centers inspected. Exposure and timing unknown.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect", type=Path)
    mode.add_argument("--camera", type=Path)
    parser.add_argument("--tile-id", type=lambda s: int(s, 0), required=True)
    parser.add_argument("--sha256")
    parser.add_argument("--layout", choices=("rgb", "rgbx", "bgrx"))
    parser.add_argument("--quad", nargs=8, type=float)
    placement.arguments(parser)
    args = parser.parse_args(argv)
    try:
        if args.camera:
            require(args.sha256 and args.quad and not args.layout,
                    "camera requires --sha256 and --quad without a raw layout")
            result = camera(args.camera, args.sha256, args.quad, expected=args.tile_id)
        else:
            require(args.quad is None, "exact frames do not accept corners")
            result = inspect(args.inspect, args.tile_id, digest=args.sha256, layout=args.layout)
        result = placement.compare(result, kernel_path=args.kernel_path, kernel_sha256=args.kernel_sha256,
                                   expected_kernel_pa=args.expected_kernel_pa)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 3 if result["status"] == "BINARY_ONLY" else 0


if __name__ == "__main__":
    raise SystemExit(main())
