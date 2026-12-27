"""Relate sealed App compression types to saved decoder observations. No guest starts."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

from . import app_seal, replay
from .volume import check, inputs
from offline.root_contract import prelink

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"offline"))
from check_candidate import KERNEL, Mach, metadata
from stack_abi import named

APP_META = "4062a8eab4e71f373a1977c9ed6b04d75a153f895f19b6abd1c6f27cacd1180f"
FRESH = ("test-6_b7wuta", "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578")
PROFILE = (3, 4, 7, 8, 9, 10, 11, 12)
SAMPLES = ("_vfsinit", "_IOFindBSDRoot", "_timer_intr", "md_mount_ret", "init_fallback")
EXTRA = "root.decompressor14"
STOCK = ("d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9", 124518400)


def pinned(path, digest, size=8 << 20):
    raw = inputs.regular(path, size)
    check(sha256(raw).hexdigest() == digest, "unexpected " + path.name)
    return raw


def demand(media):
    app = pinned(media/app_seal.APP, app_seal.DIGEST, app_seal.SIZE)
    # Exact casy receipt also checked against Image4 in root_path.media.
    root = pinned(media/"Cryptex1,AppVolume", APP_META, 229)
    rows, _, _ = app_seal.catalog(app, root[37:69])
    modes, compression = {}, {}
    for key, val in rows:
        tag, = struct.unpack_from("<Q", key)
        oid, typ = tag & ((1 << 60)-1), tag >> 60
        if typ == 3:
            modes[oid] = struct.unpack_from("<H", val, 80)[0]
        elif typ == 4 and key[10:] == b"com.apple.decmpfs\0":
            check(oid not in compression and val[4:8] == b"fpmc", "duplicate compression metadata")
            compression[oid] = struct.unpack_from("<I", val, 8)[0]
    binaries = Counter(compression[i] for i in modes if modes[i] == 0o100755)
    check(Counter(compression.values()) == {9: 377, 14: 1372} and binaries == {14: 30},
          "unexpected App compression")
    return dict(files_by_type=Counter(compression.values()), executable_files_by_type=binaries)


def declarations(path, stock):
    data = pinned(path, *(STOCK if stock else prelink.COMPRESSED))
    kc = Mach(data, 0, 12)
    rows = metadata(kc)
    providers = {}
    for bundle, row in rows.items():
        for info in row.get("IOKitPersonalities", {}).values():
            for name, flag in info.items():
                match = re.fullmatch(r"com\.apple\.AppleFSCompression\.providesType(\d+)", name)
                if match:
                    i = int(match[1])
                    check(flag is True and i not in providers, "ambiguous type provider")
                    providers[i] = bundle
    expected = dict.fromkeys(PROFILE, prelink.ZLIB)
    if stock:
        expected[5] = "com.apple.AppleFSCompression.AppleFSCompressionTypeDataless"
    check(providers == expected and len(rows) == (391 if stock else 18), "unexpected declared types")
    summary = dict(prelink_records=len(rows), declared_types=sorted(providers))
    if stock:
        return summary
    header = pinned(inputs.LAB/"check-devices/xnu/bsd/sys/decmpfs.h",
                    "de165f10f5ee333a0c2ed69d49a5e81cdaeb0e394ee270a036f76248f970713d")
    source = pinned(inputs.LAB/"check-devices/xnu/bsd/kern/decmpfs.c",
                    "d0663dd1268eed67e69e1f116694fc7e18d12430a124faf67148eb5d84aae8f6")
    check(re.search(rb"CMP_MAX\s*=\s*255\b", header) and b"*decompressors[CMP_MAX]" in source
          and source.index(b"if (decompressors[type] != NULL)") <
          source.index(b"IOCatalogueMatchingDriversPresent(providesName)"), "XNU decoder lookup")
    kernel = Mach(data, kc.files[KERNEL][1], 2)
    table = named(kernel, {"_decompressors"})["_decompressors"]
    base, size, _, _ = kernel.segments["__DATA"]
    check(base <= table <= base+size-255*8 and table%8 == 0 and table%4096+15*8 <= 4096,
          "decoder array bounds")
    return summary, table


def slots(reads, table):
    """Only report occupancy. Never follow a callback or pad unobserved slots."""
    prefix = reads["root.decompressors"]
    page, = prefix["pages"]
    check(int(page["va"], 16) == table and page["size"] == 13*8, "unexpected prefix range")
    ids = replay.decoder_ids(prefix)
    occupied = None
    if EXTRA in reads:
        one = reads[EXTRA]
        more, = one["pages"]
        raw = bytes.fromhex(one["raw"])
        check(len(raw) == more["size"] == 8 and sha256(raw).hexdigest() == one["sha256"]
              and int(more["va"], 16) == table+14*8 and int(more["pa"], 16) == int(page["pa"], 16)+14*8
              and table%4096+15*8 <= 4096 and more["path"] == page["path"], "wrong supplementary slot")
        occupied = any(raw)
    return dict(prefix_occupied=ids, type14_occupied=occupied, type14_decode_proven=False)


def archive(folder, digest, table):
    report = json.loads(pinned(folder/"result.json", digest))
    check(report["kernel_sha256"] == prelink.COMPRESSED[0] and
          report["ram_fixture"]["sha256"] == replay.ram.RESTORE and
          report["root_follow"]["stop"] == "_panic" and report["boot_demonstrated"] is False,
          "unexpected guest profile")
    observed, pages, addresses = {}, [], set()
    total = 0
    for name, expected in report["files"].items():
        if not name.endswith("-translations.json"):
            continue
        snap = json.loads(pinned(folder/name, expected))
        total += 1
        pages.extend(page for row in snap["reads"].values() for page in row["pages"])
        if "root.decompressors" not in snap["reads"]:
            continue
        addresses.add(int(snap["reads"]["root.decompressors"]["pages"][0]["pa"], 16))
        stage = name.removesuffix("-translations.json")
        row = slots(snap["reads"], table)
        ids = row["prefix_occupied"]
        expect = [] if stage == SAMPLES[0] else [1] if stage == SAMPLES[1] else [1, *PROFILE]
        check(ids == expect == report["root_follow"]["samples"][stage]["decmpfs"],
              "decoder observation drift")
        observed[stage] = row
    check(set(observed) == set(SAMPLES) and len(addresses) == 1, "stage coverage")
    physical, = addresses
    # Look for even partial incidental coverage through a second mapping.
    for page in pages:
        for key, addr in (("va", table), ("pa", physical)):
            start = int(page[key], 16)
            check(start + page["size"] <= addr+112 or start >= addr+120,
                  "revisit archived slot coverage")
    return dict(report_sha256=digest, timebase=report["timebase"], translation_files=total,
                page_spans=len(pages), stages=observed)


def review(media, chain):
    required = demand(media)
    stock = declarations(inputs.APPLE/"kernelcache.decompressed", True)
    guest, table = declarations(inputs.LAB/"root-prelink/apfs-w08yv6tg/kernel.macho", False)
    captures = [replay.ORIGINALS[key][:2] for key in ("native19", "scaled24")] + [FRESH]
    results = {name: archive(chain/name, digest, table) for name, digest in captures}
    return dict(app=required, original=stock, guest=guest, captures=results,
                guest_type14="UNOBSERVED", guest_app_volume_read=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path, default=replay.CHAIN)
    parser.add_argument("--media", type=Path, required=True)
    try:
        report = review(**vars(parser.parse_args()))
    except (ValueError, KeyError, IndexError, OSError, TypeError, struct.error) as exc:
        parser.error(str(exc))
    print(json.dumps(report, sort_keys=True, indent=2))
