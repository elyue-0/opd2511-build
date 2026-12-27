"""Measure a photograph of the two ArmVirt references in one original video frame.

This command never accepts board markers or returns a board-video decision.
"""
import argparse
import json
from pathlib import Path
from statistics import median

from entry_optical import calibration, reference, sequence as seq, video
from telemetry.decode import require
from telemetry_ladder import camera_code as cc, takeover_bits


def _one(raster, quad, phase, expected):
    result = dict(accepted=False, quad=list(quad), reference_sha256=expected["sha256"])
    try:
        w, h, sample, points = seq.oriented(*raster, quad)
        centers = {cell: [tuple(sample(*xy)) for xy in block]
                   for cell, block in cc._centers(w, h, points).items()}
        measurements = [cc._measure(centers[p]) for p in cc.INTERIOR]
        bits, _ = cc._separate(measurements, border=False)
        refs = [[median(m["rgb"][ch] for m, bit in zip(measurements, bits) if bit == group)
                 for ch in range(3)] for group in (0, 1)]
        result["reference_rgb"] = refs
        colored = set(centers) - set(cc.INTERIOR) - {(0, 0)}
        if phase == "orange":
            colored = colored.difference(*cc.SIDES.values())
        border = [pixel for p in sorted(colored) for pixel in centers[p]]
        result["border"] = calibration.describe(border, refs, phase)
        result["locator"] = calibration.describe(centers[0, 0], refs, "origin")

        require(seq.colors(w, h, sample, points) == phase, "unexpected marker")
        if phase == "orange":
            reading = takeover_bits._read(w, h, sample, points)
            require(reading["status"] == "CALIBRATED", "orange calibration failed")
            record = reading["decoded"]
            require(record["profile"] == "panel-twin-vm" and
                    all(record[k] == expected[k] for k in ("post", "code", "return_daif")),
                    "wrong ArmVirt orange reference")
            payload = record["post"]
        else:
            reading, _ = seq._yellow(w, h, sample, points, expected["entry"]["tile_id"])
            require(reading["profile"] == "armvirt-candidate" and reading["raw"] == expected["raw"],
                    "wrong ArmVirt yellow reference")
            payload = reading["entry"]
        require(payload["hz"] == 62_500_000 and result["border"]["outside"] == 0 and
                result["locator"]["outside"] == 0, "reference clock or color disagreement")
        result.update(accepted=True, vm_label=hex(payload["tile_id"]), crc16=reading["crc16"])
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def inspect(path, digest, frame_index, key, orange_quad, yellow_quad):
    require(type(frame_index) is int and 0 <= frame_index < 36000, "frame index")
    require(key in reference.VM, "unknown reference")
    expected, _ = reference.reference_evidence(key)
    with video._original(path, digest) as src, video._stream(src) as (container, stream, tb, av):
        for index, frame in video._frames(container, stream, tb):
            if index != frame_index:
                continue
            info = video._metadata(frame)
            raster, raster_hash = video._raster(frame, digest=True)
            orange = _one(raster, orange_quad, "orange", expected["takeover_appearance"])
            yellow = _one(raster, yellow_quad, "yellow", expected["entry_appearance"])
            ok = orange["accepted"] and yellow["accepted"]
            return seq.NO_CLAIM | dict(
                status="ARMVIRT_REFERENCE_EXPOSURE" if ok else "REFERENCE_REFUSED",
                scope="One exposure of two virtual references. No board labels or timing accepted.",
                reference_pair=key, source_sha256=digest.lower(), video=info,
                codec=stream.codec_context.name, time_base=str(tb), frame=index, pts=frame.pts,
                rgb_sha256=raster_hash, pyav=av.__version__, libraries=av.library_versions,
                orange=orange, yellow=yellow)
        raise ValueError("frame past end of video")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("video", type=Path)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--reference", choices=tuple(reference.VM), required=True)
    cli.add_argument("--frame", required=True, type=int)
    for phase in ("orange", "yellow"):
        cli.add_argument("--" + phase + "-quad", required=True, type=float, nargs=8,
                         help="outer corners clockwise from blue in original stored raster")
    args = cli.parse_args()
    try:
        result = inspect(args.video, args.sha256, args.frame, args.reference, args.orange_quad, args.yellow_quad)
    except (ValueError, OSError, EOFError, OverflowError) as exc:
        cli.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "ARMVIRT_REFERENCE_EXPOSURE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
