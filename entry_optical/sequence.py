"""Strict same-stream optical observations. No boot or device authorization."""

from argparse import ArgumentParser
from dataclasses import dataclass
from fractions import Fraction
import json
import re
from statistics import median

from entry_telemetry import decode, placement
from telemetry.decode import require
from telemetry_ladder import camera_code as cc, optical, takeover_bits

# Mixed exposures can occur while the old orange corners are being replaced.
# Classify only when the old and new colors are both directly observed.
CORNERS = tuple((x, y) for y in range(16) for x in range(16)
                if (x in (0, 15) and y > 12) or (y in (0, 15) and x > 12))
NO_CLAIM = dict(physical_handoff="HOLD", camera_origin_verified=False,
                unedited_recording_verified=False, same_execution_verified=False,
                boot_demonstrated=False, terminal_pc_observed=False, arm_init_observed=False)


@dataclass(frozen=True)
class Candidate:
    source: str
    size: int
    orange: int
    yellow: int
    pe_sha256: str
    manifest_sha256: str
    handoff: str | None


# These are separate reviews, even though the linked diagnostic kernel and
# optical codec are identical. There is no fallback to the other profile.
CANDIDATES = {
    "d9f319bc": Candidate("run-v8lmcOmz", 26262016, 0xd9f319bc, 0xb9f319bc,
        "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c",
        "463b7242eb109ec594b939c4d10136723fc31d138063127ab07f6fdfe4123175", None),
    "d6681808": Candidate("run-vGojFqqA", 26265088, 0xd6681808, 0xb6681808,
        "ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192",
        "2ce34f7c7f83c7399c6f0744800647e58f9c52efbefdca8209110134ee3a452e", "guarded-v1"),
}
KERNEL = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"


@dataclass(frozen=True)
class Profile:
    orange: int
    yellow: int
    review: dict
    windows: tuple
    pe_sha256: str
    manifest_sha256: str

    def layout(self, tables):
        result = placement.derive(tables, self.review)
        base = int(result["inferred_window_pa"], 16)
        from board_entry_memory.check import SPAN
        require(any(lo <= base and base+SPAN <= hi for lo,hi in self.windows),
                "implied x25 conflicts with the frozen board policy")
        return result | dict(static_exclusions_checked=True, live_map_observed=False,
                             dynamic_reservations_verified=False)


def reviewed(name):
    """Bind the chosen PE, identity and static exclusions before reading pixels."""
    from board_entry_memory.check import WORK, sealed
    from entry_board import labels
    from entry_telemetry import kernel
    from physical.check import exclude
    require(name in CANDIDATES, "unreviewed board candidate")
    candidate = CANDIDATES[name]
    source = WORK / "entry-integration" / candidate.source
    meta = json.loads(sealed(source / "input.json", candidate.manifest_sha256))
    panel, log = meta["ids"]["board"], meta["log_ids"]["board"]
    require((panel,log) == (candidate.orange,candidate.yellow) and f"{panel:08x}" == name
            and meta.get("handoff_profile") == candidate.handoff, "candidate identity mismatch")
    pe = sealed(source / "workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/BoardEntryLogger.efi",
                candidate.pe_sha256)
    require(len(pe) == candidate.size and
            labels._image(pe, panel, log)["pe_sha256"] == candidate.pe_sha256,
            "board image or labels")
    require(meta["kernel_sha256"] == KERNEL, "kernel input")
    _, review = kernel.admit(WORK / "kernel/52109868284/mach.opd2511.entrylog", KERNEL)

    def ranges(file, array):
        path = f"Opd2511B22Pkg/Library/{file}.h"
        body = sealed(source / path, meta["sources"][path]).decode("ascii")
        region = body.split(f"OPD_RANGE {array}[] = {{", 1)[1].split("};", 1)[0]
        rows = re.findall(r"\{\s*(0x[0-9a-fA-F]+)ULL,\s*(0x[0-9a-fA-F]+)ULL\s*\}", region)
        require(0 < len(rows) == region.count("{"), "incomplete static ranges")
        return [(int(a,16), int(b,16)) for a,b in rows]

    ram = ranges("BoardRanges", "OpdAndroidRam")
    deny = ranges("BoardRanges", "OpdAndroidReserved") + ranges("BoardDenyB14", "B14BoardDeny")
    return Profile(panel, log, review, tuple(exclude(ram, deny)),
                   candidate.pe_sha256, candidate.manifest_sha256)


def oriented(w, h, read, quad):
    """Map declared outer corners in the raw raster to logical TL TR BR BL.

    The first point MUST be the blue corner. No pixel search, mirror, rescale,
    EXIF/display rotation, interpolation or trial of alternative decodings.
    """
    cc.project(w, h, quad)
    x, y, a, b = quad[:4]
    if abs(a-x) > abs(b-y):
        if a > x:
            return w, h, read, tuple(quad)
        transform = lambda i,j: (w-i,h-j)
        sample = lambda i,j: read(w-1-i,h-1-j)
        width, height = w,h
    elif b > y:
        transform = lambda i,j: (j,w-i)
        sample = lambda i,j: read(w-1-j,i)
        width, height = h,w
    else:
        transform = lambda i,j: (h-j,i)
        sample = lambda i,j: read(j,h-1-i)
        width, height = h,w
    corners = tuple(n for i,j in zip(quad[::2],quad[1::2]) for n in transform(i,j))
    return width, height, sample, corners


def _corners(w, h, sample, quad):
    """A coarse locator only. Never use it to accept a complete reading."""
    project = cc.project(w,h,quad)
    def center(x,y):
        u,v = project((x+.5)/16, (y+.5)/16)
        require(2 <= u < w-2 and 2 <= v < h-2, "color sample outside raster")
        return [tuple(sample(i,j)) for j in range(v-2,v+3) for i in range(u-2,u+3)]
    cc._locator(center(0,0))
    markers = set()
    for x,y in CORNERS:
        rgb = tuple(map(median,zip(*center(x,y))))
        if decode._yellow(rgb, (0,)*3, (255,)*3):
            markers.add("yellow")
        else:
            markers.add(optical.chroma(rgb))
    return markers


def locate(w, h, sample, quad):
    """Navigation only, including early markers outside the orange-yellow pair."""
    markers = _corners(w, h, sample, quad)
    require(markers <= {"green", "violet", "cyan", "orange", "yellow"}, "unexpected marker")
    if markers == {"orange", "yellow"}:
        return "transition"
    return next(iter(markers)) if len(markers) == 1 else "mixed"


def colors(w, h, sample, quad):
    phase = locate(w, h, sample, quad)
    require(phase in ("orange", "yellow", "transition"), "unrelated marker")
    return phase


def read_marker(w, h, sample, quad, profile):
    """Do not use the expected ID, CRC or expected color to repair a sample."""
    phase = colors(w,h,sample,quad)
    if phase == "transition":
        return dict(marker=phase)
    if phase == "orange":
        image = takeover_bits._read(w,h,sample,quad)
        record = image["decoded"]
        require(image["status"] == "CALIBRATED", "orange relative calibration failed")
        require(record["marker"] == phase and record["post"]["tile_id"] == profile.orange,
                "wrong orange candidate")
        require(record["post"]["mpidr"] == 0x80000000 and record["post"]["hz"] == 19_200_000,
                "wrong orange CPU or clock")
        return dict(marker=phase, raw=image["raw"], crc16=image["crc16"], trailer=image["trailer"],
                    edge_code=record["code"], first_return_daif=record["return_daif"],
                    fields=record["post"])
    report, _ = _yellow(w, h, sample, quad, profile.yellow)
    return dict(marker=phase, raw=report["raw"], crc16=report["crc16"],
                trailer=report["trailer"], fields=report["entry"])


def _yellow(w, h, sample, quad, expected):
    cells, metrics = decode._sample(w,h,sample,quad)
    require(metrics["calibrated"], "yellow relative calibration failed")
    # The historical yellow reader requires a blue locator in every window.
    # Also require its measured hue and the same black/white referenced color
    # as on the orange side of the transition.
    for pt in cc._centers(w,h,quad)[0,0]:
        require(optical.chroma(tuple(sample(*pt)), *metrics["reference_rgb"]) == "origin",
                "inconsistent yellow locator color")
    return decode.decode_grid(cells, expected), metrics


@dataclass(frozen=True)
class Exposure:
    index: int
    pts: int
    raster_sha256: str
    reading: dict


def summarize(exposures, time_base, profile):
    """Accept a contiguous orange run followed by one contiguous yellow run."""
    require(type(time_base) is Fraction and time_base > 0, "invalid time base")
    require(0 < len(exposures) <= 600, "invalid analysis interval")
    phases = {"orange": [], "transition": [], "yellow": []}
    order = tuple(phases)
    state = 0
    for i, shot in enumerate(exposures):
        if i:
            previous = exposures[i-1]
            require(shot.index == previous.index+1, "skipped frame")
            elapsed = (shot.pts-previous.pts)*time_base
            require(0 < elapsed <= Fraction(1,15), "non-monotonic PTS or frame gap")
        marker = shot.reading["marker"]
        require(marker in phases and order.index(marker) >= state, "marker out of order")
        state = order.index(marker)
        phases[marker].append(shot)

    def plateau(phase):
        group = phases[phase]
        require(len(group) >= 8 and (group[-1].pts-group[0].pts)*time_base >= Fraction(2,5),
                "insufficient stable " + phase + " observations")
        first = group[0].reading
        require(all(s.reading == first for s in group), "inconsistent " + phase + " readings")
        distinct = len({s.raster_sha256 for s in group})
        require(distinct >= 3, "repeated stills in " + phase + " interval")
        return first | dict(first_frame=group[0].index, last_frame=group[-1].index,
                            count=len(group), distinct_rasters=distinct,
                            duration_s=str((group[-1].pts-group[0].pts)*time_base))

    a,b = plateau("orange"), plateau("yellow")
    gap = (phases["yellow"][0].pts-phases["orange"][-1].pts)*time_base
    require(gap <= Fraction(1,10) and len(phases["transition"]) <= 2,
            "unresolved transition interval")
    require((profile.orange >> 28, profile.yellow >> 28) == (13,11)
            and (profile.orange ^ profile.yellow) == 0x60000000
            and profile.orange & 0xfffffff, "invalid reviewed pair")
    old, new = a["fields"], b["fields"]
    require((old["tile_id"],new["tile_id"]) == (profile.orange,profile.yellow)
            and old["daif"] == new["daif"] == 0x3c0
            and old["mpidr"] == new["mpidr"] == 0x80000000
            and old["hz"] == new["hz"] == 19_200_000, "conflicting records")
    layout = profile.layout(new["bootstrap_pagetables"])
    return NO_CLAIM | dict(
        status="CALIBRATED_VIDEO_INTERVAL", ordered_marker_samples=True,
        scope="One declared interval in one digested stream. Center samples and stored timestamps "
              "only. No assertion of capture provenance, physical execution or final wait PC.",
        candidate=f"{profile.orange:08x}", log_id=hex(profile.yellow),
        pe_sha256=profile.pe_sha256, manifest_sha256=profile.manifest_sha256,
        orange=a, yellow=b, linked_layout=layout, time_base=str(time_base),
        transition_gap_s=str(gap), transitional_frames=len(phases["transition"]),
        frames=[dict(index=s.index, pts=s.pts, rgb_sha256=s.raster_sha256,
                     marker=s.reading["marker"]) for s in exposures])

if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", choices=tuple(CANDIDATES), required=True)
    key = parser.parse_args().candidate
    try:
        bound = reviewed(key)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(NO_CLAIM | dict(status="STATIC_OPTICAL_PROFILE", candidate=key,
        orange=hex(bound.orange), yellow=hex(bound.yellow), bytes=CANDIDATES[key].size,
        pe_sha256=bound.pe_sha256, manifest_sha256=bound.manifest_sha256, kernel_sha256=KERNEL,
        handoff_profile=CANDIDATES[key].handoff,
        table_offset=hex(bound.review["logger"]["offsets"]["_bootstrap_pagetables"]),
        scope="Review of the independently selected image. No camera observation."),indent=2))
