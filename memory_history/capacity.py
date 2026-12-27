"""Offline arithmetic over archived Android and ArmVirt summaries, in separate domains."""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re

from memory_history import report as h
from memory_history.provenance import B13, read
from physical import check as tables
from physical.check import need

KIB = 1 << 10
MIB = 1 << 20
GIB = 1 << 30
GB = 10**9
EVIDENCE = Path("/mnt/e/OPD2511/evidence")
PHASE = "phase0/capture-20261225-001843-cf5efd39"
SUMMARY = "79ae85888eefcc2880738a41c370329bf8bb8ee0a9e478e381fb6c3977731b7d"
PHYSICAL = "56dd58bdcef99d6c5dd9bc9f7b6fbc1acc5d000b0d75a8c115a806255ad41025"
LISTS = {
    "controls": "6c0c32633e4ec7c07d403123246cdf57265f2dc2a7eeb1b7d17eb15da40a673f",
    "prior-traces": "6eb341cf4093a09698336246a14c6d0034b0f8004df9c4358498cb7c937b67b7",
    "virtual-root": "becd520c4706d6ebe4881178f318ae91e4a9aa79c68ec8fffabd436803cda34a",
}
REPORT_SET = "5dfef7eb8f83dabbeda816d3e5c94af16d365fd997dffdcb046ba962cd2f9ec0"


def amount(value):
    need(type(value) is int and value >= 0, "invalid byte count")
    return dict(bytes=value, GB=f"{Decimal(value)/GB:.9f}", GiB=f"{Decimal(value)/GIB:.9f}",
                delta_from_16GB_bytes=value-16*GB, delta_from_16GiB_bytes=value-16*GIB)


def measure(rows):
    """Sweep half-open intervals. Extra multiplicity and overlapped area differ at depth > 2."""
    changes = Counter()
    positive = []
    for a, b in rows:
        need(type(a) is type(b) is int and 0 <= a <= b <= 1 << 64, "invalid interval")
        if a == b:
            continue
        positive.append((a, b))
        changes[a] += 1
        changes[b] -= 1
    depth = previous = 0
    area = Counter()
    for boundary in sorted(changes):
        if depth:
            area[depth] += boundary - previous
        depth += changes[boundary]
        previous = boundary
    total = sum(b-a for a, b in positive)
    union = sum(area.values())
    unique = sum(b-a for a, b in set(positive))
    need(depth == 0 and sum(k*v for k, v in area.items()) == total, "interval accounting drift")
    return dict(rows=len(rows), empty_rows=len(rows)-len(positive),
                repeated_nonempty_rows=len(positive)-len(set(positive)),
                sum_bytes=total, union_bytes=union, covered_twice_or_more_bytes=union-area[1],
                excess_bytes=total-union, identical_row_excess_bytes=total-unique,
                other_overlap_excess_bytes=unique-union,
                bytes_at_depth={str(k): v for k, v in sorted(area.items())})


def iomem(text):
    # Linux iomem's end address is inclusive, unlike the archived JSON summaries.
    out = {"System RAM": [], "reserved": []}
    for line in text.splitlines():
        if not line.strip().endswith((": System RAM", ": reserved")):
            continue
        m = re.fullmatch(r"\s*([a-fA-F0-9]+)-([a-fA-F0-9]+)\s*:\s*(System RAM|reserved)\s*", line)
        need(m is not None, "invalid iomem row")
        start, last = (int(x, 16) for x in m.groups()[:2])
        need(start <= last < 1 << 64, "invalid inclusive range")
        out[m[3]].append((start, last+1))
    return {name: sorted(v) for name, v in out.items()}


def phase_zero(records, policy, dt):
    base = records / PHASE
    data = json.loads(read(base/"phase0-summary.json", SUMMARY))

    def txt(name):
        return read(base/name, data["files"][name]["sha256"]).decode("utf-8-sig")

    raw = txt("HARDWARE_SUMMARY.txt")
    field, = [line.removeprefix("memtotal=") for line in raw.splitlines() if line.startswith("memtotal=")]
    match = re.fullmatch(r"MemTotal:\s+([0-9]+) kB", field)
    need(match and field == data["memtotal"], "MemTotal record mismatch")
    ram_kib = int(match[1])
    ranges = iomem(txt("iomem.txt"))
    b13 = json.loads(read(records/B13, policy["source_hashes"]["upload/reserved-evidence.json"]))
    filtered = b13["sources"]["iomem_filtered"]
    need(filtered["capture_state"] == "CAPTURED" and iomem(filtered["stdout"]) == ranges,
         "Phase 0 and B13 memory tables differ")
    for key, name in (("system_ram", "System RAM"), ("reserved", "reserved")):
        need(ranges[name] == sorted((int(r["base"], 16), int(r["end_exclusive"], 16))
                                    for r in data["iomem"][key]), "iomem summary mismatch")
    for key, name in (("memory_ranges", "android_ranges"), ("reserved_ranges", "active_static_reserved")):
        reported = sorted(tuple(int(r[k], 16) for k in ("base", "size", "end_exclusive"))
                          for r in data["device_tree"][key])
        baseline = sorted((r["base"], r["size"], r["end_exclusive"])
                          for r in dt[name] if r["active_in_android_dt"])
        need(reported == baseline and all(a+n == b for a, n, b in baseline), "B8 DT summary mismatch")
    return ram_kib, ranges


def android(workspace, records):
    policy, dt, snapshots, hashes = h.historical_inputs(workspace, records)
    mem_kib, source = phase_zero(records, policy, dt)
    raw = {"system_ram": source["System RAM"], "iomem_reserved": source["reserved"]}
    for key in ("android_ranges", "active_static_reserved"):
        raw[key] = [(r["base"], r["end_exclusive"]) for r in dt[key] if r["active_in_android_dt"]]
    stats = {}
    canonical = {name: tables.merge(v) for name, v in raw.items()}
    for name, rows in raw.items():
        stats[name] = measure(rows) | dict(merged_intervals=len(canonical[name]))
        need(stats[name]["union_bytes"] == tables.extent(canonical[name]), "union disagreement")
    ram, banks = canonical["system_ram"], canonical["android_ranges"]
    fixed, reserved = canonical["active_static_reserved"], canonical["iomem_reserved"]
    deny = tables.merge(reserved + fixed)
    need(reserved == h.intervals(policy["iomem_reserved_merged"]) and
         deny == h.intervals(policy["augmented_deny_metadata"]), "archived reservation mismatch")
    outside = tables.exclude(banks, ram)
    repeated = tables.merge([r for r, count in Counter(raw["iomem_reserved"]).items() if count > 1])
    need(outside == repeated and not tables.exclude(ram, banks), "reassess DT and RAM table difference")
    filtered = tables.exclude(banks, deny)
    need(filtered == tables.exclude(ram, deny), "residual disagreement")
    unlocated = [r["size"] for r in dt["dynamic_reserved"] if r.get("size")]
    need(len(unlocated) == policy["dynamic_size_requests"], "dynamic request count")
    captures = {}
    all_ranges = []
    for label, snapshot in snapshots.items():
        decoded = tables.decode(snapshot)
        visible = h.visible(decoded, filtered)
        all_ranges.extend(visible)
        captures[label] = dict(type7_bytes=sum(b-a for a, b, k, *_ in decoded if k == 7),
                               screened_bytes=tables.extent(visible))
    survey = measure(all_ranges)
    common = survey["bytes_at_depth"].get(str(len(captures)), 0)
    need(survey["sum_bytes"] == sum(r["screened_bytes"] for r in captures.values()),
         "snapshot measurement mismatch")
    return dict(phase0_sha256=SUMMARY, history_hashes=hashes, memtotal_kib=mem_kib,
                memtotal=amount(mem_kib*KIB), memavailable_bytes=None, tables=stats,
                dt_exclusive_tail_bytes=tables.extent(outside),
                system_ram_minus_memtotal_bytes=tables.extent(ram)-mem_kib*KIB,
                reserve_intersection_bytes=tables.extent(tables.intersect(fixed, reserved)),
                reserve_union_bytes=tables.extent(deny),
                reserve_inside_system_ram_bytes=tables.extent(tables.intersect(deny, ram)),
                reserve_outside_dt_bytes=tables.extent(tables.exclude(deny, banks)),
                residual_after_clipped_union=amount(tables.extent(filtered)),
                unlocated_requests=len(unlocated), unlocated_request_bytes=sum(unlocated),
                historical_efi=captures, coverage_across_snapshots=survey, historical_intersection=amount(common))


def geometry(report):
    """Check nested allocation amounts only. Do not expose or choose any guest addresses."""
    if "reservation" not in report:
        need(not ({"ram_fixture", "esp"} & report.keys()), "disk without a reservation")
        return None
    block, bank = report["reservation"], report["guest_ram_bytes"]
    mapped, prefix, total = (block[k] for k in ("initially_mapped", "prefix", "size"))
    need(all(type(n) is int and n > 0 for n in (bank, mapped, prefix, total)) and
         mapped == report["l2_blocks_each"]*2*MIB and prefix == 16*KIB and
         total == mapped+prefix <= bank, "inconsistent VM reservation")
    if "_gDramSize" in report:
        need(int(report["_gDramSize"], 16) == bank, "inconsistent VM bank")
    result = dict(guest_ram_bytes=bank, initially_mapped_bytes=mapped, prefix_bytes=prefix,
                  reservation_bytes=total)
    if "ram_fixture" not in report:
        need("esp" not in report, "unbound ESP")
        return result
    disk = report["ram_fixture"]
    start = int(block["start"], 16)
    pa, top = (int(disk[k], 16) for k in ("pa", "top"))
    payload = top - start - prefix
    need(type(disk["size"]) is int and type(disk["window"]) is int and disk["window"] == mapped
         and 0 <= start < start+prefix <= pa < top <= start+mapped and
         pa+disk["size"] == top, "RAMDisk extent")
    result.update(ramdisk_bytes=top-pa, before_ramdisk_bytes=payload-disk["size"],
                  payload_bytes=payload, mapped_after_payload_bytes=mapped-prefix-payload)
    if "esp" in report:
        esp = report["esp"]
        need(all(type(esp[k]) is int for k in ("payload_bytes", "payload_offset", "bytes"))
             and payload == esp["payload_bytes"] and 0 < esp["payload_offset"] <= esp["bytes"]-payload,
             "ESP extent")
        result["host_esp_bytes"] = esp["bytes"]
    return result


def guests(chain, evidence):
    logs = evidence / "checkpoint-20261227-2130/logs"
    names = ["test-6_b7wuta"]
    for group, digest in LISTS.items():
        paths = read(logs / (group+".paths"), digest).decode("ascii").splitlines()
        names.extend(line.split("/")[-1] for line in paths if re.fullmatch(r"build-ci/chain/test-[a-z0-9_]{8}", line))
    index = sha256()
    grouped = defaultdict(int)
    missing = unrecorded = 0
    for name in sorted(set(names)):
        path = chain/name/"result.json"
        need(not path.is_symlink() and not path.parent.is_symlink(), "redirected guest input")
        digest = "-"
        if not path.exists():
            missing += 1
        else:
            raw = read(path)
            digest = sha256(raw).hexdigest()
            row = geometry(json.loads(raw))
            if row is None:
                unrecorded += 1
            else:
                grouped[tuple(row.items())] += 1
        index.update((name+" "+digest+"\n").encode("ascii"))
    need(index.hexdigest() == REPORT_SET, "archived chain result inventory drift")
    standalone = json.loads(read(evidence/"physical-52054760086.json", PHYSICAL))
    q = standalone["qemu"]
    prefix, payload, room = (q[k] for k in ("prefix_bytes", "payload_bytes", "bootstrap_headroom"))
    need(prefix == q["tail_not_boot_mapped"] and prefix+payload+room == standalone["window_bytes"]
         == q["initial_l2_blocks_each"]*2*MIB and standalone["required_span"] == prefix+standalone["window_bytes"],
         "standalone summary mismatch")
    return dict(input_records=len(names), unique_names=len(set(names)),
                repeated_paths=len(names)-len(set(names)), result_missing=missing,
                result_without_reservation=unrecorded, explicit_reservations=sum(grouped.values()),
                inventory_sha256=REPORT_SET,
                profiles=[dict(row) | {"reports": grouped[row]} for row in sorted(grouped)],
                prior_standalone=dict(payload_bytes=payload, mapped_after_payload_bytes=room,
                                      window_bytes=standalone["window_bytes"], prefix_bytes=prefix,
                                      reservation_bytes=standalone["required_span"]))


def report(workspace=h.WORKSPACE, records=h.RECORDS, evidence=EVIDENCE, chain=None):
    return dict(scope="Historical capacity arithmetic only", physical_handoff="HOLD",
                allocation_authorized=False, installed_bytes=None, decimal_reference=amount(16*GB),
                binary_reference=amount(16*GIB), android=android(workspace, records),
                armvirt=guests(chain or workspace/"build-ci/chain", evidence))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=h.WORKSPACE)
    parser.add_argument("--records", type=Path, default=h.RECORDS)
    parser.add_argument("--evidence", type=Path, default=EVIDENCE)
    parser.add_argument("--chain", type=Path)
    print(json.dumps(report(**vars(parser.parse_args())), indent=2))
