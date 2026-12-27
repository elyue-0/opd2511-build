"""Compare archived GPT endpoints. No device access, storage changes or boot actions."""
import argparse
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
from uuid import UUID
from zlib import crc32

from . import geometry

check, regular = geometry.check, geometry.regular
HISTORIC_AUDIT = "audit-v2-20261224-224141-05578f3c.json"
AFTER = {
    "d6d0b980": "0a1fdf791f87b6450446f78ecf4a7bb5450a28125eb65c0a305528bc54e0aab1",
    "d30cfec8": "d961fc58aa7cf363f9f17b6e8a2685aa18faa5cbcdff84489127cad946294b53",
    "d68e303d": "16b61c310a1b836deeaf80afd4c0ae6d8b99aa30c68196817f69d577a04d0c2a",
}
SLOT = "ro.boot.slot_suffix"
SECTOR = 4096
HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
ENTRY = struct.Struct("<16s16sQQQ72s")


@dataclass(frozen=True)
class Endpoint:
    created: datetime
    verified: datetime
    manifest: str
    suffix: str
    attributes: dict
    pieces: dict


def instant(value):
    parsed = datetime.fromisoformat(value)
    check(parsed.utcoffset() is not None, "timestamp needs a timezone")
    return parsed


def read_record(path, expected=None):
    data = regular(path, 1 << 20)
    digest = sha256(data).hexdigest()
    check(expected is None or digest == expected, "audit receipt drift")

    def unique(pairs):
        result = dict(pairs)
        check(len(result) == len(pairs), "duplicate JSON key")
        return result

    return json.loads(data, object_pairs_hook=unique), digest


def history(base, android, snapshot):
    # Each pinned return binds its attempt. That receipt in turn binds the
    # original Android baseline, including the selected partition names.
    records = []
    target = android["android"]
    check(len(target["hashes"]) == 29 and target["properties"][SLOT] == "_a", "baseline scope")
    previous = snapshot.verified.timestamp()
    for label, digest in AFTER.items():
        folder = base / ("panel-" + label + "-once")
        after, _ = read_record(folder / "after.json", digest)
        action, _ = read_record(folder / "attempt.json", after["attempt_sha256"])
        before, _ = read_record(folder / "baseline.json", action["baseline_sha256"])
        check(previous <= before["timestamp"] < action["timestamp"] < after["timestamp"] and
              before["label"] == action["label"] == "0x" + label and
              before["efi_sha256"] == action["efi_sha256"] == after["efi_sha256"] and
              after["status"] == "ANDROID_RETURN_VERIFIED" and
              action["status"] == "ATTEMPT_CONSUMED_BEFORE_TRANSPORT" and
              before["android"] == after["android"] == target, "historic Android receipt mismatch")
        reused = before.get("fresh") is False
        check(reused == (label == "d30cfec8") and
              (not reused or before["timestamp"] == previous), "historic baseline chronology")
        previous = after["timestamp"]
        records.append(dict(label=label, same_android_record=True, selected_payload_hashes=29,
                            reused_previous_return=reused, slot_suffix="_a", gpt_pair_verified=False))
    return records, previous


def check_copy(raw, rows, spec, where, last, incoming):
    header = spec["header"]
    check(spec["status"] == "verified" and len(raw) == SECTOR and
          header["entry_count"] in (32, 128) and header["entry_size"] == ENTRY.size and
          header["entry_blocks"] * SECTOR == len(rows) == header["entry_count"] * ENTRY.size,
          "copy shape")
    fields = HEADER.unpack_from(raw)
    # Use the complete header and array CRCs. Never modify either on disk.
    check(fields == (b"EFI PART", 65536, HEADER.size, header["header_crc32"], 0, where,
                     last if where == 1 else 1, header["first_usable"], header["last_usable"],
                     UUID(header["disk_guid"]).bytes_le, header["entry_lba"], header["entry_count"],
                     ENTRY.size, header["entry_crc32"]) and
          fields[3] == crc32(raw[:16] + bytes(4) + raw[20:HEADER.size]) and
          fields[-1] == crc32(rows), "GPT header, location or CRC")
    expected = {p["index"]: p for p in spec["partitions"]}
    for i, (kind, uid, start, end, flags, name) in enumerate(ENTRY.iter_unpack(rows), 1):
        if kind == bytes(16):
            check(i not in expected, "missing GPT entry")
            continue
        row = expected.pop(i, None)
        check(row is not None and (kind, uid, start, end, name.decode("utf-16-le").split("\0")[0]) ==
              (UUID(row["type_guid"]).bytes_le, UUID(row["unique_guid"]).bytes_le,
               row["start_lba"], row["end_lba"], row["name"]), "GPT entry drift")
        check(type(row["attributes"]) is int and row["attributes"] == flags, "attribute evidence mismatch")
        incoming[(i, row["name"])] = flags
    check(not expected, "extra manifest entry")


def endpoint(path, original, reference_audit, aliases, *, historical=False):
    """A verified v2 audit must resolve the exact legacy alias issue, if present."""
    folder = path.parent
    audit, _ = read_record(path, geometry.AUDIT if historical else None)
    manifest, digest = read_record(folder / "manifest.json", audit["original_manifest_sha256"])
    check(digest == audit["original_manifest_sha256"] and (digest == geometry.MANIFEST) is historical and
          audit["schema"] == 2 and audit["kind"] == "offline_gpt_integrity_not_restore_test" and
          audit["status"] == "verified" and audit["total_partitions"] == 156 and
          audit["total_raw_files"] == 30 and manifest["schema"] == 1 and
          manifest["kind"] == original["kind"] and
          manifest["status"] == audit["original_status"] and manifest["status"] in ("incomplete", "complete") and
          not manifest.get("offline_verify_error") and not manifest.get("final_check_error"),
          "unverified, incomplete or reused snapshot")
    device = manifest["device"]
    suffix = device[SLOT]
    check(device == audit["device"] == original["device"] | {SLOT: suffix} and suffix in ("_a", "_b")
          and manifest["disks"].keys() == audit["disks"].keys() == original["disks"].keys(),
          "board identity or disk set")
    mapping = regular(folder / "partition-map.txt", 1 << 20)
    links = re.findall(r"(\S+) -> /dev/block/(sd[a-f]\d+)\s*$", mapping.decode(), re.M)
    check(manifest["partition_map_sha256"] == audit["partition_map_sha256"] ==
          sha256(mapping).hexdigest() and len(links) == len(aliases) and dict(links) == aliases and
          audit["kernel_evidence"] == reference_audit["kernel_evidence"], "partition map receipt")
    created, verified = instant(manifest["created"]), instant(audit["verified_at"])
    check(created <= verified, "audit predates acquisition")
    pieces, attrs = {}, {}
    for disk, old in original["disks"].items():
        rec = manifest["disks"][disk]
        checked = audit["disks"][disk]
        current = rec["copies"]
        parts = current["primary"]["partitions"]
        expected = old if manifest["status"] == "incomplete" else {"status": "verified", "errors": []}
        check(rec["status"] == expected["status"] and rec["errors"] == expected["errors"] and
              rec["geometry"] == old["geometry"] and rec["files"] == checked["files"] and
              rec["files"].keys() == old["files"].keys() and
              checked["confirmed_hidden_aliases"] == reference_audit["disks"][disk]["confirmed_hidden_aliases"] and
              len(parts) == checked["partitions"] == len(old["copies"]["primary"]["partitions"]) and
              parts == current["backup"]["partitions"] and not rec["warnings"],
              "disk shape or acquisition failure")
        for row, ref in zip(parts, old["copies"]["primary"]["partitions"]):
            check(row == ref | {"attributes": row["attributes"]}, "partition layout changed")
        raw = {}
        for name, ref in old["files"].items():
            record = rec["files"][name]
            data = regular(folder / disk / name, ref["bytes"])
            h = sha256(data).hexdigest()
            check(record == ref | {"sha256": h} and len(data) == ref["bytes"], "GPT piece mismatch")
            raw[name] = data
            pieces[disk + "/" + name] = h
        mbr = raw["lba0.bin"]
        check(mbr[510:512] == b"\x55\xaa" and 0xee in mbr[450:514:16] and
              raw["primary-entries.bin"] == raw["backup-entries.bin"], "protective MBR or copy mismatch")
        last = old["geometry"]["sectors"] - 1
        for side, where in (("primary", 1), ("backup", last)):
            head, previous = current[side]["header"], old["copies"][side]["header"]
            check(head == previous | {k: head[k] for k in ("entry_crc32", "header_crc32")},
                  "header geometry changed")
            decoded = {}
            check_copy(raw[side + "-header.bin"], raw[side + "-entries.bin"], current[side],
                       where, last, decoded)
            if side == "primary":
                attrs.update({(disk, i, name): val for (i, name), val in decoded.items()})
    check(len(attrs) == 156 and len(pieces) == 30, "snapshot coverage")
    return Endpoint(created, verified, digest, suffix, attrs, pieces)


def projection(flags):
    """SHIFTPHONES QcomModulePkg 7d391d8b field layout, no OPPO ABI assertion."""
    check(type(flags) is int and 0 <= flags < 1 << 64, "invalid attributes")
    value = (flags >> 48) & 255
    return dict(raw=f"0x{flags:016x}", priority=value & 3, active=bool(value & 4),
                retry_count=(value >> 3) & 7, successful=bool(value & 64), unbootable=bool(value & 128))


def compare(before, after, between):
    check(before.verified < between < after.created and before.manifest != after.manifest,
          "unordered or reused evidence")
    check(before.attributes.keys() == after.attributes.keys() and before.pieces.keys() == after.pieces.keys(),
          "incomparable endpoints")
    changes = []
    for key, value in sorted(before.attributes.items()):
        if after.attributes[key] != value:
            disk, idx, name = key
            changes.append(dict(entry=disk + str(idx), name=name, changed_bits=hex(value ^ after.attributes[key])))
    pieces = sorted(k for k, value in before.pieces.items() if after.pieces[k] != value)
    matched = before.suffix == after.suffix and not (changes or pieces)
    return dict(endpoints_equal=matched, slot_suffixes=[before.suffix, after.suffix],
                changed_pieces=pieces, changed_attributes=changes, between=between.isoformat(),
                before_manifest=before.manifest, after_manifest=after.manifest,
                absence_of_intermediate_writes_proven=False)


def review(records, evidence, before_audit=None, after_audit=None, between=None):
    args = geometry.load(records, evidence)
    geometry.validate(*args)
    original, audit, android, aliases = args
    reference = (original, audit, aliases)
    source = records / "gpt" / geometry.SNAPSHOT / HISTORIC_AUDIT
    base = endpoint(source, *reference, historical=True)
    runs, last_return = history(evidence.parent, android, base)
    selected = {name: projection(value) for (_, _, name), value in base.attributes.items()
                if name in {"boot_a", "boot_b"}}
    result = dict(scope="Saved GPT metadata and Android receipts only", device_access=False,
                  boot_authorized=False, historical_created=base.created.isoformat(),
                  slots_using_reference_layout=selected, oppo_attribute_abi_verified=False,
                  historical_android=runs, metadata_pieces=len(base.pieces),
                  partition_entries=len(base.attributes), pair=None)
    fields = [before_audit, after_audit, between]
    if any(v is not None for v in fields):
        check(all(v is not None for v in fields), "both audits and an intervening time are required")
        before = endpoint(before_audit, *reference)
        check(before.created.timestamp() > last_return, "baseline predates third Android return")
        result["pair"] = compare(before, endpoint(after_audit, *reference), instant(between))
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for option in ("records", "evidence", "before-audit", "after-audit"):
        cli.add_argument("--" + option, type=Path, required=option in ("records", "evidence"))
    cli.add_argument("--between", help="ISO-8601 timestamp with timezone between the two snapshots")
    try:
        result = review(**vars(cli.parse_args()))
    except (AttributeError, ValueError, KeyError, TypeError, OSError, struct.error) as exc:
        cli.error(str(exc))
    print(json.dumps(result, indent=2))
    return 2 if result["pair"] and not result["pair"]["endpoints_equal"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
