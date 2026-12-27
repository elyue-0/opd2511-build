"""Cross-check saved GPT metadata, never raw sectors, devices or partition data."""
import hashlib
import json
import re

from offline.apfs_fixture.inputs import check, regular

MANIFEST = "53a33a778d2f821106955b757e5071a609ba09aa0f12c1cef4e6f795a29a01a4"
AUDIT = "97c0e538b555e08234dd80d2b1db651e387ec2d01182e7ca9a1fad3e3160c67e"
ANDROID = "760ba5015e620cf1222e1cb155d7d0a3509858e5618e60fd5c2e1ec65d9fb45d"
SNAPSHOT = "snapshot-20261224-223602-04d7db32"


def pinned(path, digest):
    data = regular(path, 4 << 20)
    check(hashlib.sha256(data).hexdigest() == digest, "digest mismatch " + path.name)
    return data


def load(records, evidence):
    root = records / "gpt" / SNAPSHOT
    manifest = json.loads(pinned(root / "manifest.json", MANIFEST))
    audit = json.loads(pinned(root / "audit-v2-20261224-224141-05578f3c.json", AUDIT))
    android = json.loads(pinned(evidence / "android-readonly-20261227T105225Z.json", ANDROID))
    links = pinned(root / "partition-map.txt", audit["partition_map_sha256"]).decode()
    pairs = re.findall(r"(\S+) -> /dev/block/(sd[a-f]\d+)\s*$", links, re.M)
    check(len(pairs) == len(dict(pairs)) == len(set(v for _, v in pairs)), "ambiguous aliases")
    return manifest, audit, android, dict(pairs)


def validate(manifest, audit, android, links):
    # The original report was incomplete owing to non-unique last_parti
    # symlinks. Require the separate v2 audit and independently join all five
    # last_parti entries to its archived Linux 512-byte-unit observations.
    check(manifest["status"] == audit["original_status"] == "incomplete" and
          audit["status"] == "verified" and audit["kind"] == "offline_gpt_integrity_not_restore_test"
          and audit["original_manifest_sha256"] == MANIFEST and
          audit["partition_map_sha256"] == manifest["partition_map_sha256"], "v2 provenance")
    check(android["status"] == "ANDROID_BASELINE_VERIFIED" and android["authorizes_boot"] is False
          and audit["device"] == manifest["device"] and
          all(android["android"]["properties"].get(k) == v for k, v in audit["device"].items())
          and set(android["android"]["hashes"]) <= set(links), "Android evidence binding")
    evidence = {item["device"]: item for item in audit["kernel_evidence"]}
    check(len(evidence) == len(audit["kernel_evidence"]) == 5, "Linux alias evidence")
    disks = manifest["disks"]
    check(disks.keys() == audit["disks"].keys() == {"sd" + c for c in "abcdef"}, "disk set")
    total, missing, mapped = 0, 0, set()
    for name, disk in disks.items():
        geometry, copies = disk["geometry"], disk["copies"]
        sectors, bs = geometry["sectors"], geometry["sector_bytes"]
        check(bs == 4096 and sectors * bs == geometry["bytes"], "sector geometry")
        primary, backup = copies["primary"], copies["backup"]
        head, other = primary["header"], backup["header"]
        parts = primary["partitions"]
        check(primary["status"] == backup["status"] == "verified" and
              parts == backup["partitions"] and head["current_lba"] == other["alternate_lba"] == 1
              and head["alternate_lba"] == other["current_lba"] == sectors - 1 and
              all(head[key] == other[key] for key in ("entry_crc32", "entry_count", "entry_size",
                  "entry_blocks", "first_usable", "last_usable", "disk_guid")), "primary/backup mismatch")
        check(head["entry_size"] == 128 and head["entry_count"] in (32, 128) and
              head["entry_lba"] == 2 and head["entry_blocks"] == head["entry_count"] // 32 and
              head["entry_lba"] + head["entry_blocks"] <= head["first_usable"] and
              head["last_usable"] < other["entry_lba"] and
              other["entry_lba"] + other["entry_blocks"] <= sectors - 1, "GPT bounds")
        check(len(parts) == audit["disks"][name]["partitions"] == len({p["index"] for p in parts}),
              "entry count")
        hidden, prev = [], head["first_usable"] - 1
        for part in sorted(parts, key=lambda p: p["start_lba"]):
            a, b, i, label = (part[k] for k in ("start_lba", "end_lba", "index", "name"))
            check(1 <= i <= head["entry_count"] and prev < a <= b <= head["last_usable"]
                  and part["bytes"] == (b - a + 1) * bs, "partition geometry")
            prev = b
            device = name + str(i)
            check(label.casefold() != "unixnu", "storage snapshot changed")
            if label == "last_parti":
                item = evidence.pop(device, {})
                check(item.get("partname") == label and item["start_512"] * 512 == a * bs
                      and item["size_512"] * 512 == part["bytes"] and
                      item["partuuid"].lower() == part["unique_guid"].lower(), "Linux block units")
            if links.get(label) != device:
                check(label == "last_parti", "unresolved named partition")
                hidden.append(i)
                missing += 1
            else:
                mapped.add(label)
            total += 1
        check(hidden == audit["disks"][name]["confirmed_hidden_aliases"], "alias discrepancy")
    check(not evidence and missing == 4 and mapped == set(links) and
          total == audit["total_partitions"] == 156, "inventory totals")
    return disks["sda"]["copies"]["primary"]


def contrast(primary, constants):
    """Assess only the original named predicates. Do not propose new extents."""
    head, parts = primary["header"], primary["partitions"]
    named = {p["name"]: p for p in parts}
    check(len(parts) == len(named) == 15 and head["entry_lba"] == 2 and head["entry_count"] == 32
          and head["entry_size"] == 128 and constants["OPD_SECTOR_SIZE"] == 4096, "scanner shape")
    raw, data = named["rawdump"], named["userdata"]
    check(raw["start_lba"] == constants["OPD_LOG_FIRST_LBA"] and
          raw["end_lba"] == constants["OPD_RAWDUMP_LAST_LBA"], "historical logging predicate")
    first, last = constants["OPD_UNIXNU_FIRST_LBA"], constants["OPD_UNIXNU_LAST_LBA"]
    check(data["start_lba"] <= first <= last <= data["end_lba"], "legacy extent no longer in userdata")
    total = (head["last_usable"] - head["first_usable"] + 1) * 4096
    check(sum(p["bytes"] for p in parts) == total, "unaccounted usable bytes")
    return dict(usable_unallocated_bytes=0, legacy_fixed_bytes_inside_userdata=(last-first+1)*4096,
                old_logging_partition_geometry_matches=True, unixnu_label_present=False,
                sda_logical_block_bytes=4096, sda_entry_count=len(parts),
                sda_to_hardware_lun_proven=False, partition_inventory_count=156,
                hidden_aliases_reconciled=4, linux_unit_comparisons=5)
