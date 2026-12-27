"""Opt-in takeover tile reader, for one exact VM frame or one static original.

An orange border encodes the first MRS after return. The stage-2 interior
encodes a later sample after retention. Neither samples the moment of the call.
The image alone cannot establish EBS, an executing binary, or kernel entry.
Earlier markers can be visually identical across versions. Select the format
and check the label against a separately reviewed build.
"""
import argparse
import json
from pathlib import Path
from statistics import median

from telemetry.decode import record, require
from telemetry_ladder import camera_code as cc, optical, phase

FORMAT = "takeover"
MASKED = 0x3c0
RETURN_POINT = "first_mrs_after_return"


def _returned(word):
    require(type(word) is int and word >> 4 == 3, "orange code prefix")
    value = (word & 15) << 6
    return dict(code=word, return_daif=value, border_daif=value, sample_point=RETURN_POINT)


def decode_grid(cells, expected):
    """Require four complete independent words and all eleven color modules."""
    require(len(cells) == 16 and all(len(row) == 16 for row in cells), "incomplete grid")
    marker = cells[15][15]
    if marker != "orange":
        decoded = phase.decode_grid(cells, expected)
        if marker == "cyan":
            require(decoded["border_daif"] == MASKED, "post-retention DAIF")
        return decoded

    normalized = [list(row) for row in cells]
    words = []
    for side in phase.EDGES:
        word = 0
        for i in range(0, 12, 2):
            (x,y),(u,v) = side[i:i+2]
            a,b = cells[y][x],cells[v][u]
            require(type(a) is int and type(b) is int and (a,b) in ((0,1),(1,0)),
                    "missing or non-complementary orange pair")
            word = (word << 1) | a
            normalized[y][x] = normalized[v][u] = marker
        words.append(word)
    require(len(set(words)) == 1, "orange edge disagreement")
    require(all(type(cells[y][x]) is int for x,y in cc.INTERIOR), "invalid payload module")
    fields = _returned(words[0])
    decoded = optical.decode_grid(normalized, expected)
    require(decoded["post"]["daif"] == MASKED, "post-retention DAIF")
    return decoded | fields


def inspect(path, expected):
    """Read every pixel of the 96x96 tile in an 800x600 ArmVirt PNG or BGRX."""
    require(optical.profile(expected) in ("panel-twin-vm","ebs-ladder-vm"), "expected VM profile")
    (w,h,sample),digest = phase._input(path, expected, False)
    require((w,h) == (800,600), "expected ArmVirt screen")
    decoded = decode_grid(optical.exact_grid(sample,352,252), expected)
    return phase.SCOPE | decoded | dict(format=FORMAT,inspection=phase.EXACT,sha256=digest)


def sequence(frames, expected):
    """Combine exact VM outputs only. A camera sample cannot stand in for a frame."""
    require(len(frames) == 4 and all(f.get("format") == FORMAT for f in frames),
            "four takeover frames required")
    result = phase.sequence(frames, expected)
    fields = _returned(frames[3].get("code"))
    require(all(frames[3].get(k) == v for k,v in fields.items()), "inconsistent first return sample")
    require(result["post_retention_daif"] == MASKED, "post-retention DAIF")
    result["markers"][3].update(fields)
    return result | dict(format=FORMAT,return_daif=fields["return_daif"])


def _sample(w,h,sample,quad):
    # No expected label, register value, or VM image participates in sampling.
    coords = cc._centers(w,h,quad)
    centers = {point:[tuple(sample(*p)) for p in points] for point,points in coords.items()}
    cc._locator(centers[0,0])
    measured = [cc._measure(centers[p]) for p in cc.INTERIOR]
    bits,stats = cc._separate(measured,border=False)
    cells = [[None]*16 for _ in range(16)]
    for (x,y),bit in zip(cc.INTERIOR,bits,strict=True):
        cells[y][x] = bit
    refs = [tuple(median(c["rgb"][i] for c,b in zip(measured,bits) if b == bit) for i in range(3))
            for bit in (0,1)]

    def color_at(point):
        labels = {optical.chroma(p,*refs) for p in centers[point]}
        require(len(labels) == 1, "mixed border colors")
        return labels.pop()

    marker = color_at((15,15))
    require(marker in optical.COLORS, "unknown corner")
    edges = {}
    if marker != "green":
        for name,side in cc.SIDES.items():
            edges[name] = cc._edge([cc._measure(centers[p]) for p in side])
            for (x,y),bit in zip(side,edges[name]["centers"],strict=True):
                cells[y][x] = int(bit)
        require(len({s["bits"] for s in edges.values()}) == 1, "four sides disagree")
    for (x,y) in centers:
        if cells[y][x] is None:
            cells[y][x] = color_at((x,y))
    # Recover the candidate from the observed bits. Then check every sampled
    # border field and the same CRC independently of any caller-supplied ID.
    payload = [row[:] for row in cells]
    for x,y in centers:
        if (x,y) != (0,0) and (x in (0,15) or y in (0,15)):
            payload[y][x] = "post" if marker == "orange" else "pre"
    observed = record(payload)
    decoded = decode_grid(cells,observed["tile_id"])
    return decoded | dict(candidate=hex(observed["tile_id"]),payload_metrics=stats,edges=edges,
                          locator_rgb=[median(c) for c in zip(*centers[0,0])])


def camera(path,digest,quad,*,expected=None):
    """Read one SHA-bound original JPEG or PNG. Reject any incomplete sample."""
    (w,h,sample),digest,trailer = cc._input(path,digest)
    decoded = _sample(w,h,sample,quad)
    if expected is not None:
        optical.profile(expected)
        require(decoded[decoded["payload_source"]]["tile_id"] == expected, "wrong candidate label")
    return phase.SCOPE | decoded | dict(
        format=FORMAT,inspection="center-5x5-only",complete_sequence=False,
        scope="one static raster, 256 measured centers only, module edges and other exposures unobserved",
        sha256=digest,quad=list(quad),samples=6400,raster_size=[w,h],jpeg_trailer_bytes=trailer,
        physical_ebs="UNRESOLVED")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect",type=Path)
    mode.add_argument("--camera",type=Path)
    p.add_argument("--tile-id",type=lambda s:int(s,0))
    p.add_argument("--sha256")
    p.add_argument("--quad",nargs=8,type=float)
    args = p.parse_args()
    try:
        if args.camera:
            require(args.quad and args.sha256, "camera requires --sha256 and --quad")
            result = camera(args.camera,args.sha256,args.quad,expected=args.tile_id)
        else:
            require(args.tile_id is not None and args.sha256 is None and args.quad is None,
                    "exact VM mode requires only --inspect and --tile-id")
            result = inspect(args.inspect,args.tile_id)
    except (ValueError,OSError) as exc:
        p.error(str(exc))
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
