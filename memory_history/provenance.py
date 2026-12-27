"""Reconcile saved historical map logs, Android DTB and B13 reservations. File reads only."""
import argparse
from base64 import b64encode
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

from memory_history import report as h
from physical import check as archive
from physical.check import need, PAGE

HERE = Path(__file__).resolve().parent
SOURCE = json.loads((HERE / "sources.json").read_bytes())
DTB = "live-opd2511-20261225.dtb"
BASELINE = "b13-reserved-evidence-v1/dynamic-nodes.json"
B13 = "efi-test/b13-reserved-20261226-174745-284623/reserved-evidence.json"
SEAM = 40 * h.GIB


def read(path, digest=None):
    need(path.is_file() and not path.is_symlink(), "missing regular input " + path.name)
    raw = path.read_bytes()
    need(digest is None or sha256(raw).hexdigest() == digest, "input drift " + path.name)
    return raw


def dt_reader(workspace):
    """Load just the three source-pinned files needed for the existing UniXNU reader."""
    directory = (workspace / "b33-xnu-work/b33-49gdmrso/UniXNU/scripts/unixnu").resolve()
    for name, digest in json.loads((HERE.parent / "board/sources.json").read_bytes())["unixnu"].items():
        read(directory / name, digest)
    sys.path.insert(0, str(directory.parent))
    try:
        from unixnu import devicetree as dt
        need(Path(dt.__file__).resolve() == directory / "devicetree.py", "unexpected FDT reader")
        return dt
    finally:
        sys.path.pop(0)


def lines(table):
    fields = [table["count"], table["descriptor_size"], table["descriptor_version"],
              int(table["gop_interface"], 16)]
    yield "OPDUSB1 H %04X %04X %08X %016X" % tuple(fields)
    for i, (a, b, kind, va, attr) in enumerate(archive.decode(table)):
        wire = struct.pack("<I4Q", kind, a, va, (b-a)//PAGE, attr)
        yield f"OPD D{i:04X}:" + b64encode(wire).decode("ascii")
    yield "OPDUSB1 F " + table["fnv64"].upper()


def check_log(raw, doc, selected):
    """Regenerate the exact descriptor messages, including every transaction phase."""
    records = [s.removeprefix("(bootloader) ") for s in raw.decode("ascii").splitlines()]
    actual = [s for s in records if s.startswith(("OPDUSB1 ", "OPD D", "OPDB11 SNAP", "OPDB12 SNAP"))]
    if "snapshots" in doc:
        need(selected == archive.canary(doc), "incorrect transaction phase")
        expected = []
        for phase in ("PRE", "POST", "FINAL"):
            expected += [doc["schema"] + " SNAP " + phase, *lines(doc["snapshots"][phase]),
                         doc["schema"] + " SNAP_END " + phase]
    else:
        need(selected == doc.get("memory_map", doc), "incorrect map")
        expected = list(lines(selected))
    need(actual == expected, "query log and JSON disagree")
    return sum(line.startswith("OPD D") for line in expected)


def map_origins(workspace, records, captures, digests):
    need(SOURCE.keys() == captures.keys(), "archive list")
    origins = {}
    for name, info in SOURCE.items():
        path = records / info["relative"]
        raw = read(path.with_name("query.log"), info["query_sha256"])
        code = read(records / info["collector"], info["collector_sha256"]).decode("ascii")
        # Inspect collector text as data. No imports or launches of historical collectors.
        prefix, date, clock, fraction = path.parent.name.rsplit("-", 3)
        expr = f'("{prefix}-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f"))'
        need(code.count(expr) == 1, "unconfirmed folder timestamp source")
        stamp = datetime.strptime(date+clock+fraction, "%Y%m%d%H%M%S%f")
        recorded = read(path.with_name("efi-sha256.txt")).decode("ascii").strip()
        need(recorded == info["recorded_efi_sha256"], "recorded EFI identity")
        doc = json.loads(read(path, digests[name]))
        selected = captures[name]
        count = check_log(raw, doc, selected)
        across = [(i, a, b, t) for i, (a, b, t, _, _) in enumerate(archive.decode(selected))
                  if a < SEAM < b]
        need(len(across) == 1 and across[0][3] == 7, "reassess 40 GiB firmware boundary")
        index, a, b, _ = across[0]
        origins[name] = dict(info, json_sha256=digests[name], folder_local=stamp.isoformat(),
                             embedded_utc=None, schema=doc["schema"], rows_selected=selected["count"],
                             all_log_rows_checked=count, fnv64=selected["fnv64"],
                             covering_type7_row=dict(index=index, start=hex(a), end_exclusive=hex(b)))
    b8 = workspace / "b8-admission-v1/evidence"
    read(b8 / "query.log", SOURCE["bootenv"]["query_sha256"])
    origins["bootenv"]["workspace_copy"] = "b8-admission-v1/evidence/bootenv.json"
    return origins


def tree_inputs(workspace, records, dt_meta, baseline):
    raw = read(records / DTB, baseline["source_dtb_sha256"])
    dt = dt_reader(workspace)
    root = dt.read_fdt(raw)
    _, total, structs, _, reserve, version = struct.unpack_from(">6I", raw)
    need(total == len(raw) and version == 17 and reserve+16 <= structs and
         struct.unpack_from(">QQ", raw, reserve) == (0, 0), "reassess FDT reservation header")
    memory, = [n for n in root.children if n.enabled() and n.strings("device_type") == ["memory"]]
    reserved, = [n for n in root.children if n.enabled() and n.name == "reserved-memory"]
    need(memory.name == "memory" and reserved.properties.get("ranges") == b"" and
         all(n.scalar("#address-cells") == n.scalar("#size-cells") == 2 for n in (root, reserved)),
         "address and size cells")
    entries = dt.registers(memory)
    need(entries == [(r["base"], r["size"]) for r in dt_meta["android_ranges"]] and
         all(r["node"] == "/memory" and r["active_in_android_dt"] and
             r["base"] + r["size"] == r["end_exclusive"] for r in dt_meta["android_ranges"]),
         "B8 Android RAM order or extent")
    static = []
    dynamic = {}
    for n in reserved.children:
        if n.enabled():
            key = "/reserved-memory/" + n.name
            if "reg" in n.properties:
                static.extend((key, a, size) for a, size in dt.registers(n))
            else:
                need(key not in dynamic, "duplicate dynamic property owner")
                dynamic[key] = n.properties
    need(sorted(static) == sorted((r["node"], r["base"], r["size"]) for r in dt_meta["active_static_reserved"]),
         "static DT mismatch")
    adjacent = sorted((a, a+size, i) for i, (a, size) in enumerate(entries)
                      if size and (a == SEAM or a+size == SEAM))
    need(len(adjacent) == 2 and adjacent[0][1] == adjacent[1][0] == SEAM, "missing adjacency")
    return dict(relative=DTB, sha256=baseline["source_dtb_sha256"], bytes=total, fdt_version=version,
                memory_node="/memory", reg_entries=len(entries), zero_length_entries=sum(size == 0 for _, size in entries),
                static_entries=len(static),
                adjacent_reg_entries=[dict(index=i, start=hex(a), end_exclusive=hex(b), bytes=b-a)
                                      for a, b, i in adjacent]), dynamic


def dynamic_requests(properties, dt_meta, baseline, evidence, policy):
    """Cross-check each B13 decoded property against both DT captures."""
    indexed = {r["node"]: r for r in dt_meta["dynamic_reserved"]}
    need(len(indexed) == len(properties) == evidence["node_matches"] == evidence["node_total"]
         == policy["dt_matches"] and indexed.keys() == properties.keys(), "DT node population")
    source = evidence["sources"]["live_dt"]
    need(source["exit"] == 0 and source["capture_state"] == "CAPTURED", "missing B13 DT read")
    expected = ["DT_AVAILABLE"]
    groups = {name: dict(count=0, bytes=0) for name in ("below_4gib", "above_or_at_4gib", "both")}
    iommu, requests = [], {}
    for ref, observed in zip(baseline["nodes"], evidence["dt_nodes"], strict=True):
        name = ref["node"]
        props = properties[name]
        need(observed["node"] == name and observed["all_match"] and name not in requests
             and name not in iommu and observed["kind"] == ref["kind"], "B13 node identity")
        for prop, value in ref["properties_hex"].items():
            kind = "HEX" if value is not None else "MISSING"
            need(props.get(prop) == (bytes.fromhex(value) if value is not None else None) and
                 observed["properties"][prop] == dict(status=kind, hex=value, matches_frozen=True),
                 "B13 property mismatch " + name + " " + prop)
            expected.append(f"P {name.split('/')[-1]} {prop} {kind}" + ("" if value is None else " " + value))
        base = indexed[name]
        need("reg" not in props and not base["runtime_usable"] and not ref["runtime_usable"] and
             base["size"] == ref["size"] and base["alignment"] == ref["alignment"] and
             base["no_map"] == ref["no_map"] == ("no-map" in props) and
             base["reusable"] == ref["reusable"] == ("reusable" in props), "B8 and B13 drift")
        if ref["kind"] == "iommu_only":
            need("iommu-addresses" in props and "size" not in props and ref["size"] is None
                 and not ref["alloc_ranges"], "unexpected physical IOMMU request")
            iommu.append(name)
            continue
        need(ref["kind"] == "dynamic_size_request" and len(props["size"]) == 8 and
             len(props["alloc-ranges"]) == 16, "reassess allocation constraints")
        size, = struct.unpack(">Q", props["size"])
        lo, length = struct.unpack(">QQ", props["alloc-ranges"])
        end = lo + length
        alignment = struct.unpack(">Q", props["alignment"])[0] if "alignment" in props else None
        need(size == ref["size"] and alignment == ref["alignment"] and
             ref["alloc_ranges"] == [dict(base=lo, size=length)] and 0 < size <= length and
             end <= 1 << 64, "dynamic range or size")
        group = "below_4gib" if end <= 4*h.GIB else "above_or_at_4gib" if lo >= 4*h.GIB else "both"
        groups[group]["count"] += 1
        groups[group]["bytes"] += size
        requests[name] = dict(size=size, alignment=alignment, alloc_start=hex(lo), alloc_end_exclusive=hex(end),
                              no_map=ref["no_map"], reusable=ref["reusable"], group=group, physical_base=None)
    need(source["stdout"].splitlines() == expected and len(requests) == policy["dynamic_size_requests"] and
         len(iommu) == policy["iommu_only"], "B13 raw DT evidence")
    sources = evidence["sources"]
    names = set(re.findall(r"assigned reserved memory node ([\w,.-]+)", sources["dmesg_filtered"]["stdout"]))
    need(sorted(names) == policy["named_assignments"] and
         all("/reserved-memory/" + n in requests for n in names), "dmesg name drift")
    possible_high = groups["above_or_at_4gib"]["bytes"] + groups["both"]["bytes"]
    return dict(requests=requests, iommu_only=iommu, size_request_bytes=sum(g["bytes"] for g in groups.values()),
                by_constraint=groups, possible_high_request_bytes=possible_high, assignment_names=sorted(names),
                named_physical_addresses_confirmed=policy["named_physical_addresses_confirmed"],
                dmesg_state=sources["dmesg_filtered"]["capture_state"],
                memblock_reserved_state=sources["memblock_reserved"]["capture_state"],
                dt_properties_compared=len(expected)-1)


def exclusions(evidence, policy, dt_meta, captures):
    """Quantify only the exclusions implemented by the archived reservation metadata."""
    src = evidence["sources"]["iomem_filtered"]
    need(src["exit"] == 0 and src["capture_state"] == "CAPTURED", "missing B13 iomem")
    ram, reserved = [], []
    for line in src["stdout"].splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+)-([0-9a-f]+) : (System RAM|reserved)", line)
        need(match, "unknown iomem line")
        dest = ram if match[3] == "System RAM" else reserved
        dest.append((int(match[1], 16), int(match[2], 16)+1))
    merged = archive.merge(reserved)
    static = archive.merge(h.active(dt_meta, "active_static_reserved"))
    augmented = archive.merge(static+merged)
    need(len(reserved) == policy["iomem_reserved_raw_rows"] and
         merged == h.intervals(policy["iomem_reserved_merged"]) and
         archive.extent(merged) == policy["iomem_reserved_union_bytes"] and
         static == h.intervals(policy["static_deny_metadata"]) and
         augmented == h.intervals(policy["augmented_deny_metadata"]), "reservation union")
    (start, end), = [(a, b) for a, b in ram if a < SEAM < b]
    need(not any(a <= SEAM < b for a, b in augmented), "reassess explicit 40 GiB exclusion")
    entries = h.active(dt_meta, "android_ranges")
    android = archive.merge(entries)
    common = archive.exclude(android, augmented)
    changes = {}
    for key, table in captures.items():
        rows = archive.decode(table)
        first = h.visible(rows, archive.exclude(android, static))
        second = h.visible(rows, archive.exclude(android, augmented))
        common = h.clip(common, second)
        extra = archive.exclude(first, second)
        changes[key] = dict(further_excluded=[dict(start=hex(a), end_exclusive=hex(b)) for a, b in extra],
                            before_iomem_bytes=archive.extent(first), after_iomem_bytes=archive.extent(second),
                            further_excluded_bytes=archive.extent(first)-archive.extent(second),
                            dropped_starts=h.counts(first, h.EXTENT)["aligned_starts_including_overlaps"]-
                            h.counts(second, h.EXTENT)["aligned_starts_including_overlaps"])
    before, after = [h.counts(r, h.EXTENT) for r in (common, h.clip(common, entries))]
    lost = {k: before[k]-after[k] for k in ("aligned_starts_including_overlaps", "maximum_nonoverlapping")}
    return dict(statically_excluded_bytes=archive.extent(static), raw_iomem_reserved_rows=len(reserved),
                merged_iomem_reserved_intervals=len(merged), iomem_reserved_union_bytes=archive.extent(merged),
                augmented_exclusion_bytes=archive.extent(augmented),
                covering_system_ram=dict(start=hex(start), end_exclusive=hex(end)),
                changes_by_map=changes, excluded_dynamic_bytes_by_name=None,
                lost_if_separating_reg_entries=lost, boundary_is_confirmed_gap=False)


def review(workspace=h.WORKSPACE, records=h.RECORDS):
    policy, dt, captures, hashes = h.historical_inputs(workspace, records)
    origins = map_origins(workspace, records, captures, hashes)
    pins = policy["source_hashes"]
    base = h.pinned([records / BASELINE], pins[BASELINE])
    b13_hash = pins["upload/reserved-evidence.json"]
    evidence = h.pinned([records / B13], b13_hash)
    need(evidence["baseline_json_sha256"] == pins[BASELINE] and
         evidence["baseline_dtb_sha256"] == base["source_dtb_sha256"] and
         evidence["android_before"] == evidence["android_after"] and
         evidence["physical_handoff"] == policy["physical_handoff"] == "HOLD", "B13 evidence binding")
    tree, props = tree_inputs(workspace, records, dt, base)
    b13 = dict(relative=B13, sha256=b13_hash, captured_utc=evidence["captured_utc"],
               baseline=BASELINE, baseline_sha256=pins[BASELINE])
    return dict(scope="Historical files only. No observation of current memory or reservation ownership.",
                physical_handoff="HOLD", folder_time_basis="Collector host local time before query. UTC offset absent.",
                origins=origins, android_fdt=tree, b13=b13,
                constraints=dynamic_requests(props, dt, base, evidence, policy),
                applied_exclusions=exclusions(evidence, policy, dt, captures))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--workspace", type=Path, default=h.WORKSPACE)
    cli.add_argument("--records", type=Path, default=h.RECORDS)
    args = cli.parse_args()
    try:
        result = review(args.workspace, args.records)
    except (ImportError, OSError, KeyError, ValueError, TypeError, struct.error) as exc:
        print("REFUSED", exc, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
