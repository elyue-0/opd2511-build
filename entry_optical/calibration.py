"""Explain the frozen third trial's strict color refusals without changing them."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from telemetry.decode import require
from telemetry_ladder import camera_code as cc, optical, takeover_bits

ARCHIVE_SHA256 = "b13eca921563c55d63013e6ebe65b5b40313a8dd7e48029426f816bb8aac10da"


def deviation(rgb, black, white, expected):
    """Signed per-channel deviations from the old hue and color tests."""
    require(max(rgb) - min(rgb) >= 48 and all(b-a >= 75 for a,b in zip(black,white)),
            "weak border or references")
    target = (255,255,0) if expected == "yellow" else optical.PALETTE[expected]
    hue = [(p-min(rgb))/(max(rgb)-min(rgb))-c/255 for p,c in zip(rgb,target)]
    relative = [(p-lo)/(hi-lo)-c/255 for p,lo,hi,c in zip(rgb,black,white,target)]
    return hue, relative


def describe(pixels, refs, expected):
    """Apply precisely the historical thresholds on the original samples."""
    hues, offsets = zip(*(deviation(p, *refs, expected) for p in pixels))
    def stats(errors):
        return [dict(min=round(min(s),4), max=round(max(s),4),
                     outside=sum(abs(v) > .20 for v in s)) for s in zip(*errors)]
    return dict(target=expected, n=len(pixels), median_rgb=list(map(median,zip(*pixels))),
                raw_range=[[min(c),max(c)] for c in zip(*pixels)],
                hue_error_rgb=stats(hues), relative_error_rgb=stats(offsets),
                outside=sum(max(map(abs, h+r)) > .20 for h,r in zip(hues, offsets)))


def historical(path):
    report = takeover_bits.replay(path, ARCHIVE_SHA256, 0xd68e303d)
    require(report["status"] == "BINARY_ONLY", "unexpected historical calibration")
    results = {}
    for name, filename in (("cyan","cyan.jpg"), ("orange","final.jpg")):
        original = report["frames"][name]
        src = path / filename
        (w,h,read), digest, tail = cc._input(src, original["sha256"])
        require(not tail, "unexpected trailer")
        centers = cc._centers(w,h,original["quad"])
        coded = set(cc.INTERIOR).union(*cc.SIDES.values())
        refs = original["original_5x5"]["reference_rgb"]
        colored = [tuple(read(*p)) for cell,block in centers.items()
                   if cell not in coded and cell != (0,0) for p in block]
        require(len(colored)==275, "expected eleven color centers")
        locator = [tuple(read(*p)) for p in centers[0,0]]
        border = describe(colored, refs, name)
        blue = describe(locator, refs, "origin")
        require(border["outside"] + blue["outside"] > 0 and
                original["calibrated_reader"] == dict(accepted=False,error="uncertain border color"),
                "inconsistent calibration")
        require(sha256(src.read_bytes()).hexdigest()==digest, "original changed")
        results[name] = dict(sha256=digest, reference_rgb=refs, border=border,
                             locator=blue, crc16=original["crc16"], strict_pass=False)
    return dict(status="BINARY_ONLY", physical_handoff="HOLD", trial=3,
                scope="Historical camera samples only. Signed errors relative to the old palette. "
                      "No color correction or attribution of a camera setting.",
                max_abs_error=0.20, manifest_sha256=ARCHIVE_SHA256, frames=results)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("trial_dir", type=Path)
    try:
        print(json.dumps(historical(parser.parse_args().trial_dir), indent=2))
    except (ValueError,OSError) as exc:
        parser.error(str(exc))
