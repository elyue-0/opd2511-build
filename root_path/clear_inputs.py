"""Inventory pinned local 26C5035r source material without opening any encrypted image."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import plistlib
import struct

from . import os_index
from .volume import check, inputs, inventory

RAMDISK = inputs.LAB / "stock-restore-iwg0vqq4/component.im4p"
RECEIPT = inputs.LAB / "restore-inputs-jMztvhRm/metadata.json"
APP_REPORT = "f2ed852d2bfa9f4ee4cad48d17a59db6201fe85fa2abd5035bdc3cfb02bc87f8"
PREFIX = "6406201aa208de777b83ed397fc2a3a956fc536ab1f487610790245074c88114"


def header(first, length):
    hint = inventory.header_hint(first, length)
    if hint:
        return hint["marker"] + ("/" + hint["type"] if hint["type"] else "")
    if len(first) >= 48 and first[32:36] == b"NXSB":
        size, blocks = struct.unpack_from("<IQ", first, 36)
        check(size == 4096 and size * blocks == length, "APFS geometry")
        return "APFS/NXSB"
    if first.startswith(b"<?xml"):
        return "XML"
    if first.startswith(b"\xcf\xfa\xed\xfe"):
        return "Mach-O/64"
    raise ValueError("unrecognized header")


def inspect(path, expected, limit):
    with inventory.regular(path, limit) as (stream, size):
        kind = header(stream.read(48), size)
        stream.seek(0)
        digest = file_digest(stream, "sha256").hexdigest()
        check(digest == expected, "digest mismatch " + path.name)
        return dict(name=path.name, bytes=size, sha256=digest, header=kind)


def review(materials, media, stock=inputs.APPLE, ramdisk=RAMDISK, receipt=RECEIPT, lab=inputs.LAB):
    from . import media as customer
    from trust_inputs import materials as trust
    original = inventory.inventory(stock, ramdisk=ramdisk, receipt=receipt)
    check(original["unconfirmed_roles"] == ["RestoreKernelCache"], "restore item set")
    build = stock / "BuildManifest.plist"
    raw = trust.read(build, 48 << 20, inventory.pid1.MANIFEST)
    doc = plistlib.loads(raw)
    manifest = inventory.pid1.identity(doc)
    products = customer.signed_roles(doc, manifest, materials, stock)
    assets = {"BuildManifest": dict(name=build.name, bytes=len(raw), sha256=inventory.pid1.MANIFEST,
                                    header=header(raw[:48], len(raw)))}
    names = {"RestoreRamDisk": ramdisk.name, "KernelCache": "kernel.im4p",
             "RestoreTrustCache": Path(inventory.COMPANION).name}
    for role, entry in original["extracted_inputs"].items():
        tag = entry["header_hint"]["type"]
        assets[role] = dict(name=names[role], header="IM4P/" + tag, bytes=entry["size"],
                            sha256=entry["sha256"], member=original["roles"][role]["path"])
    assets["KernelReference"] = inspect(stock / "kernelcache.decompressed", trust.KERNEL, 128 << 20)
    for key, (pin, label, uuid) in inputs.VOLUMES.items():
        path = lab / ("volume-" + pin[:16]) / "volume.apfs"
        assets["BlankControl" if key == "macos" else "RestoreAPFS"] = dict(
            **inspect(path, pin, inputs.SIZES[key]), label=label, volume_uuid=uuid)
    for name, item in trust.MEMBERS.items():
        assets[name] = dict(**inspect(materials / name, item["sha256"], item["size"]), member=item["path"])
    previous = json.loads(trust.read(media / "media.json", 64 << 10, APP_REPORT))
    check(previous["customer_products"] == products and previous["app"]["root_hash_matches_casy"],
          "App seal receipt")
    excluded = {}
    for window, roles in customer.WINDOWS.items():
        for role, tag in zip(roles, customer.TAGS[window], strict=True):
            ref = previous["media"][window]["objects"][role]
            member = manifest[role]["Info"]["Path"]
            check(member == ref["member"] and tag == ref["tag"], "role binding")
            if member.endswith(".dmg.aea"):
                excluded[role] = dict(member=member, bytes=ref["bytes"], payload_checked=False)
                continue
            if role not in assets:
                name = member if role == "Cryptex1,AppOS" else role
                pin = os_index.PIN if role == os_index.ROLE else ref["sha256"]
                assets[role] = dict(**inspect(media / name, pin, ref["bytes"]), member=member)
            rec = assets[role]
            check(rec["member"] == member and rec["bytes"] == ref["bytes"] and
                  rec["header"] == ("APFS/NXSB" if tag == "caos" else "IM4P/" + tag),
                  "clear role " + role)
    check(set(excluded) == {"OS", "Cryptex1,SystemOS", "BaseSystem"}, "image roles")
    # This file contains one ZIP local header plus the 12-byte format prefix only.
    name = "systemos-prefix.bin"
    prefix = trust.read(media / name, 83, PREFIX)
    name_size, extra = struct.unpack_from("<HH", prefix, 26)
    check(30 + name_size + extra == 71 and len(prefix) == 83 and prefix[:4] == b"PK\x03\x04" and prefix[71:75] == b"AEA1" and
          prefix[30:30 + name_size].decode() == excluded["Cryptex1,SystemOS"]["member"], "SystemOS prefix")
    assets["SystemOSPrefix"] = dict(name=name, bytes=len(prefix), sha256=sha256(prefix).hexdigest(),
                                     header="ZIP/AEA1 prefix", member_verified=False)
    archive = original["range_receipt"]
    probes = [Path(archive["url"]).name, "OS.raw.dmg", "SystemOS.raw.dmg",
              *(item["member"] for item in excluded.values())]
    # Only record directory entry presence. A new file needs separate verification.
    found = []
    for item in probes:
        try:
            (stock / item).lstat()
        except FileNotFoundError:
            continue
        found.append(item)
    return dict(build=original["build"], customer_products=products, inputs=assets,
                archive_name=probes[0], archive_bytes=archive["zip_size"], excluded_members=excluded,
                unchecked_stock_names_present=found, whole_ipsw_verified=False,
                installed_system_verified=False, system_seal_verified=False,
                boot_authorized=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--media", type=Path, required=True)
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
