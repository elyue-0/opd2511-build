"""Count historical OPD2511 memory intervals. Reads pinned JSON files only."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

from physical import check as archive
from physical.check import PAGE, BLOCK, WINDOW, LINK, MAX, need

WORKSPACE = Path(__file__).resolve().parents[2]
RECORDS = Path("/mnt/e/OPD2511-rescue")
GIB = 1 << 30
LIMIT = 1 << 39
EXTENT = WINDOW + LINK % BLOCK


def pinned(paths, digest):
    """Read one matching regular file. Never open a device, socket or FIFO."""
    result = None
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if sha256(data).hexdigest() == digest:
            need(result is None, "ambiguous archived input " + digest)
            result = data
    need(result is not None, "missing or changed archived input " + digest)
    return json.loads(result)


def historical_inputs(workspace, records):
    b8 = workspace / "b8-admission-v1/evidence"
    b28 = workspace / "b28-board-scanout-continuity-v1/evidence"
    policy = pinned([b28 / "reservation-adjudication.json"], archive.RANGES)
    hashes = policy["source_hashes"]
    dt_hash = hashes["b8-admission-v1/evidence/android-memory.json"]
    dt = pinned([b8 / "android-memory.json"], dt_hash)
    digests = {"bootenv": hashes["upload/bootenv.json"],
               "usb_memmap": hashes["upload/memmap.json"],
               "b11_pre": archive.B11, "b12_pre": hashes["upload/ownedcanary.json"]}

    def usb(name, source):
        return pinned((records / "efi-test").glob("usb-*/" + source + ".json"), digests[name])

    captures = {
        "bootenv": pinned([b8 / "bootenv.json"], digests["bootenv"])["memory_map"],
        "usb_memmap": usb("usb_memmap", "memmap"),
        "b11_pre": archive.canary(usb("b11_pre", "alignedspan")),
        "b12_pre": archive.canary(usb("b12_pre", "ownedcanary")),
    }
    return policy, dt, captures, dict(digests, android_memory=dt_hash, reservations=archive.RANGES)


def active(dt, field):
    return sorted((row["base"], row["end_exclusive"]) for row in dt[field]
                  if row["active_in_android_dt"] and row["size"])


def intervals(rows):
    out = [(int(r["start"], 16), int(r["end_exclusive"], 16)) for r in rows]
    need(out == archive.merge(out), "noncanonical reservation intervals")
    return out


def checked(ranges):
    """Keep touching descriptors distinct even when attributes happen to match."""
    last = 0
    for lo, hi in ranges:
        need(type(lo) is type(hi) is int and last <= lo < hi <= MAX and
             (lo | hi) % PAGE == 0, "invalid or overlapping ranges")
        last = hi
    return ranges


def clip(left, right):
    """Intersect ordered lists without losing either side's internal boundaries."""
    checked(left)
    checked(right)
    i = j = 0
    result = []
    while i < len(left) and j < len(right):
        a, b = left[i]
        c, d = right[j]
        if a < d and c < b:
            result.append((max(a, c), min(b, d)))
        if b <= d:
            i += 1
        if d <= b:
            j += 1
    return result


def visible(rows, allowed):
    conventional = sorted((a, b) for a, b, kind, va, flags in rows
                          if kind == 7 and va in (0, a) and flags & 8 and not flags & ~0x101f)
    return clip(clip(conventional, allowed), [(0, LIMIT)])


def counts(ranges, size):
    """Count aligned placements and the maximum cardinality of a disjoint subset."""
    need(type(size) is int and size in (WINDOW, EXTENT), "unknown historical span")
    stride = (size + BLOCK - 1) // BLOCK
    runs = [range((lo + BLOCK - 1) & -BLOCK, hi - size + 1, BLOCK)
            for lo, hi in checked(ranges)]
    need(not ranges or ranges[-1][1] <= LIMIT, "outside historical address limit")
    histogram = Counter()
    below = over = cross = 0
    for run in runs:
        for p in run:
            histogram[p // GIB] += 1
            below += p + size <= 4 * GIB
            over += p < 4 * GIB < p + size
            cross += p // GIB != (p + WINDOW - 1) // GIB
    count = sum(map(len, runs))
    independent = sum((len(run) + stride - 1) // stride for run in runs)
    return dict(span_bytes=size, aligned_starts_including_overlaps=count,
                maximum_nonoverlapping=independent,
                starts_per_interval=list(map(len, runs)),
                union_bytes=sum(run[-1] - run[0] + size for run in runs if run),
                entirely_below_4gib=below, crossing_4gib=over, at_or_above_4gib=count-below-over,
                first_256mib_crosses_gib=cross,
                starts_by_gib={str(k): v for k, v in sorted(histogram.items())})


def describe(ranges):
    return dict(intervals=[dict(start=hex(a), end_exclusive=hex(b), bytes=b-a) for a, b in ranges],
                bytes=archive.extent(ranges), longest_bytes=max((b-a for a, b in ranges), default=0),
                longest_below_4gib_bytes=max((min(b, 4*GIB)-a for a, b in ranges if a < 4*GIB), default=0),
                window_256mib=counts(ranges, WINDOW), window_with_prefix=counts(ranges, EXTENT))


def review(workspace=WORKSPACE, records=RECORDS):
    policy, dt, captures, digests = historical_inputs(workspace, records)
    banks = checked(active(dt, "android_ranges"))
    deny = archive.merge(active(dt, "active_static_reserved") + intervals(policy["iomem_reserved_merged"]))
    need(deny == intervals(policy["augmented_deny_metadata"]), "reservation mismatch")
    # B28's board metadata coalesces touching Android memory nodes, never firmware rows.
    allowed = archive.exclude(archive.merge(banks), deny)
    common = allowed
    reports = {}
    for name, snapshot in captures.items():
        rows = archive.decode(snapshot)
        ranges = visible(rows, allowed)
        raw_bytes = sum(b-a for a, b, t, _, _ in rows if t == 7)
        if name in policy["cross_boot_maps"]:
            ref = policy["cross_boot_maps"][name]
            need((ref["map_fnv64"], ref["map_count"], ref["type7_bytes"]) ==
                 (snapshot["fnv64"], len(rows), raw_bytes) and
                 intervals(ref["new_screen_metadata_not_ownership"]) == archive.merge(ranges),
                 "historical screen drift " + name)
        reports[name] = dict(descriptor_count=len(rows), fnv64=snapshot["fnv64"],
                             raw_type7_bytes=raw_bytes, **describe(ranges))
        common = clip(common, ranges)
    strict = clip(common, banks)
    return dict(scope="Archived maps only. Counts do not imply present availability or ownership.",
                physical_handoff="HOLD", live_map_observed=False, sha256=digests,
                alignment_bytes=BLOCK, prefix_bytes=EXTENT-WINDOW, limit_exclusive=hex(LIMIT),
                unresolved_dynamic_size_requests=policy["dynamic_size_requests"],
                snapshots=reports, intersection=describe(common),
                intersection_without_joining_android_nodes=describe(strict))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--workspace", type=Path, default=WORKSPACE, help="parent of archived B8 and B28")
    cli.add_argument("--records", type=Path, default=RECORDS, help="archive containing efi-test/")
    args = cli.parse_args()
    try:
        result = review(args.workspace, args.records)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        print("REFUSED", exc, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
