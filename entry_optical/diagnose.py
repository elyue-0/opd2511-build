"""Non-chronological evidence from one original frame. Never returns a boot decision."""
import argparse
import json
from pathlib import Path

from entry_optical import sequence as seq, video
from entry_telemetry import decode
from telemetry.decode import require
from telemetry_ladder import camera_code as cc, optical, takeover, takeover_bits


def _hue(pixel):
    if decode._yellow(pixel, (0,)*3, (255,)*3):
        return "yellow"
    try:
        return optical.chroma(pixel)
    except ValueError:
        return "unknown"


def _edge(centers):
    """Require all 25 pixels of a center to agree before assigning a hue."""
    counts = {"left": {}, "right": {}}
    rows = []
    symbols = {"green": "G", "violet": "V", "cyan": "C", "orange": "O",
               "yellow": "Y", "origin": "B", "unknown": "?"}
    for y in range(16):
        row = []
        for x in range(16):
            if 0 < x < 15 and 0 < y < 15:
                row.append(" ")
                continue
            hues = {_hue(p) for p in centers[x, y]}
            hue = next(iter(hues)) if len(hues) == 1 else "unknown"
            row.append(symbols[hue])
            bucket = counts["left" if x < 8 else "right"]
            bucket[hue] = bucket.get(hue, 0) + 1
        rows.append("".join(row))
    return dict(rows=rows, symbols=symbols, raw_center_hues=counts,
                split="logical columns 0-7 / 8-15, no inference about physical routing")


def _legacy(w, h, sample, quad, coords, centers, phase, profile):
    if phase == "green":
        # Green uses a uniformly colored border without the later four codes.
        record = takeover._sample(w, h, sample, quad)
        points = takeover_bits._fixed_centers(w, h, quad, coords)
        values = [cc._measure(centers[p]) for p in cc.INTERIOR]
        bits, _ = cc._separate(values, border=False)
        cells = dict(zip(cc.INTERIOR, bits, strict=True))
        for shift in takeover_bits.SHIFTS:
            takeover_bits._fixed(sample, points, cells, phase, *shift)
        status = "CALIBRATED"
    else:
        image = takeover_bits._read(w, h, sample, quad)
        record, status = image["decoded"], image["status"]
    fields = record[record["payload_source"]]
    require(record["marker"] == phase and fields["tile_id"] == profile.orange,
            "wrong board marker or candidate")
    require(fields["mpidr"] == 0x80000000 and fields["hz"] == 19_200_000, "wrong CPU or clock")
    return dict(phase=phase, calibration=status, payload=fields, edge_code=record.get("code"),
                edge_daif=record.get("border_daif"), sample_point=record.get("sample_point"))


def observed(raster, quad, profile):
    w, h, sample, points = seq.oriented(*raster, quad)
    coords = cc._centers(w, h, points)
    centers = {p: [tuple(sample(*xy)) for xy in block] for p, block in coords.items()}
    result = seq.NO_CLAIM | dict(
        status="FRAME_DIAGNOSTIC_ONLY", quad=list(quad), candidate=f"{profile.orange:08x}",
        pe_sha256=profile.pe_sha256, manifest_sha256=profile.manifest_sha256,
        edge=_edge(centers), payload_result=None, daif_at_exit_call=None,
        scope="One frame only. No chronology, failure localization, EBS or execution decision.")
    try:
        phase = seq.locate(w, h, sample, points)
        result["coarse_marker"] = phase
        require(phase not in ("transition", "mixed"), "multiple marker colors")
        if phase == "yellow":
            reading = seq.read_marker(w, h, sample, points, profile)
            layout = profile.layout(reading["fields"]["bootstrap_pagetables"])
            result["payload_result"] = dict(phase=phase, payload=reading["fields"], calibration="CALIBRATED",
                                            static_layout=layout, crc16=reading["crc16"])
        else:
            result["payload_result"] = _legacy(w, h, sample, points, coords, centers, phase, profile)
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("video", type=Path)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--candidate", choices=tuple(seq.CANDIDATES), required=True)
    cli.add_argument("--frame", required=True, type=int)
    cli.add_argument("--quad", required=True, type=float, nargs=8)
    args = cli.parse_args()
    try:
        profile = seq.reviewed(args.candidate)
        raster, metadata = video.single_frame(args.video, args.sha256, args.frame)
        result = observed(raster, args.quad, profile)
    except (ValueError, OSError, EOFError, OverflowError) as exc:
        cli.error(str(exc))
    print(json.dumps(metadata | result, indent=2))
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
