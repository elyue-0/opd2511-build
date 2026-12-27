"""Verify the original 26C5035r App cryptex and compare installed media roles offline."""
import argparse
from hashlib import sha256, sha384
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import tomllib
from zlib import crc32

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error
from pyasn1.type import char, univ
from trust_inputs import review as trust

from . import app_code, app_seal, app_streams
from .volume import check, inputs, inventory

WS = inputs.LAB.parent
PROFILE = WS/"b33-xnu-work/b33-49gdmrso/UniXNU/profiles/os/macos-27.3-26C5035r/profile.toml"
PINS = "6b1c6b053d768fb5a7d992f713fe115195f7d6cc4eb6bb922802fe423bfbbe80"
STORAGE = "c7ea14daef0266c53075281ec8fce534f1364449ce529938a930f92e7507b374"
# Image, signed root metadata, customer cache, optional canonical metadata.
WINDOWS = {
    "OS": ("OS", "SystemVolume", "StaticTrustCache", "Ap,SystemVolumeCanonicalMetadata"),
    "SystemOS": ("Cryptex1,SystemOS", "Cryptex1,SystemVolume", "Cryptex1,SystemTrustCache"),
    "App": ("Cryptex1,AppOS", "Cryptex1,AppVolume", app_code.TRCA),
    "BaseSystem": ("BaseSystem", "BaseSystemVolume", "Ap,BaseSystemTrustCache"),
}
TAGS = {"OS": ("rosi", "isys", "trst", "msys"), "SystemOS": ("csos", "cssy", "trcs"),
        "App": ("caos", "casy", "trca"), "BaseSystem": ("bsys", "csys", "bstc")}


def reference():
    profile = tomllib.loads(trust.read(PROFILE, 128 << 10, PINS).decode())
    root, windows = profile["root"], profile["userdata"]["windows"]
    check(profile["ipsw"]["build"] == "26C5035r" and
          [w["name"] for w in windows] == ["OS", "SystemOS", "App"] and
          profile["payload"]["adt"]["root_match_volume_uuid"] == root["os_volume_uuid"] and
          root["app_volume_uuid"] == app_seal.VOLUME and root["app_image_sha256"] == app_seal.DIGEST,
          "upstream release identity")
    result = {}
    for folder in ("iceland", "canoe-kernel/board/opd2511"):
        source = WS/"upstream-references"/folder/"package/IcelandSourceStorage.cpp"
        text = trust.read(source, 128 << 10, STORAGE).decode()
        macros = dict(re.findall(r'^#define ICELAND_(\w+) "([0-9a-fA-F-]+)"$', text, re.M))
        for item in windows:
            name = item["name"]
            check(item["component"] == WINDOWS[name][0], "window role mismatch")
            pins = {k: root[name.lower()+"_"+k] for k in ("volume_uuid", "image_sha256")}
            check(all(macros[(name+"_"+k).upper()] == v for k, v in pins.items()),
                  "upstream image pin mismatch")
            result[name] = dict(**pins, optional_in_profile=item.get("optional", False))
    return result


def root_measurement(raw, tag):
    """Require the exact observed envelope and take only its first 32-byte field."""
    parsed = trust.image4.der(raw)
    check(len(raw) == 229 and parsed.tagSet == univ.Sequence.tagSet and len(parsed) == 4 and
          all(parsed[i].tagSet == char.IA5String.tagSet and str(parsed[i]) == expected
              for i, expected in enumerate(("IM4P", tag, "0"))) and
          parsed[3].tagSet == univ.OctetString.tagSet, "unexpected root envelope")
    payload = bytes(parsed[3])
    check(len(payload) == 208 and struct.unpack_from("<4I", payload) == (2, 0, 1, 32)
          and any(payload[16:48]), "root metadata layout")
    return payload[16:48]


def signed_roles(doc, original, materials, stock):
    roots = trust.anchors(stock)
    products = []
    for model in trust.MODELS:
        identities = trust.identities(doc, model)
        families = {}
        for family, anchor in roots.items():
            name = model.prefix+family+".im4m"
            lock = trust.MEMBERS[name]
            ticket = trust.read(materials/name, lock["size"], lock["sha256"])
            families[family], _ = trust.image4.ticket(ticket, model, family, anchor, identities[-1])
        for window, roles in WINDOWS.items():
            signed = families["cryptex1" if window in ("App", "SystemOS") else "macOS"]
            for tag, role in zip(TAGS[window], roles, strict=True):
                check(all(ident["Manifest"][role] == original[role] for ident in identities)
                      and signed[tag] == original[role]["Digest"], "media role drift " + role)
        products.append(model.product)
    return products


def observed(raw, entry, digest):
    check(len(raw) == entry["size"] and crc32(raw) == entry["crc32"] and sha384(raw).digest() == digest,
          "archive member size, CRC or signed identity")
    return sha256(raw).hexdigest()


def review(materials, media, source=app_streams.ZBM, stock=inputs.APPLE):
    doc = plistlib.loads(trust.read(stock/"BuildManifest.plist", 48 << 20, inventory.pid1.MANIFEST))
    inventory.roles(doc)
    roles = inventory.pid1.identity(doc)
    archive = trust.archive_members(materials)
    central = trust.read(materials/"central-index.json", 1 << 20, archive["central_inventory_sha256"])
    index = {e["name"]: e for e in json.loads(central)}
    products = signed_roles(doc, roles, materials, stock)
    measurements, entries, report = {}, {}, {}
    pins = reference()
    for window, names in WINDOWS.items():
        image, meta, cache, *others = names
        name = roles[image]["Info"]["Path"]
        base = "Firmware/"+name
        expected = [name, base+".root_hash", base+".trustcache"] + ([base+".mtree"] if others else [])
        objects = {}
        for role, path, tag in zip(names, expected, TAGS[window], strict=True):
            spec = roles[role]
            check(spec["Info"]["Path"] == path, "wrong companion path")
            entry = index[path]
            obj = dict(member=path, bytes=entry["size"], tag=tag, declare_personalize=spec["Info"]["Personalize"],
                       ticket_digest_matches_manifest=True, bytes_checked=False)
            if role == meta:
                raw = inputs.regular(media/role, 229)
                obj["sha256"] = observed(raw, entry, spec["Digest"])
                measurements[window] = root_measurement(raw, tag)
            elif role == cache:
                lock = trust.MEMBERS[role]
                raw = trust.read(materials/role, lock["size"], lock["sha256"])
                obj["sha256"] = observed(raw, entry, spec["Digest"])
                entries[window] = trust.cache_entries(raw, role)
            elif role == "Cryptex1,AppOS":
                check(path == app_seal.APP, "unexpected App image")
                app = trust.read(media/path, app_seal.SIZE, app_seal.DIGEST)
                obj["sha256"] = observed(app, entry, spec["Digest"])
            obj["bytes_checked"] = "sha256" in obj
            objects[role] = obj
        report[window] = dict(objects=objects, upstream=pins.get(window))
    check(len(set(measurements.values())) == len(measurements), "ambiguous root measurements")
    rows, extents, block = app_seal.catalog(app, measurements["App"])
    files, paths, hashes = app_streams.verify(rows, extents, block, source)
    code = app_code.verify(files, paths, entries["App"])
    check("/sbin/launchd" not in files and "/usr/lib/dyld" not in files, "unexpected App root")
    detail = dict(sha256=app_seal.DIGEST, volume_uuid=app_seal.VOLUME, checkpoint_xid=18, role=0,
                  seal_xid=13, label="AppCryptex", tree_nodes=321, tree_records=len(rows),
                  extents=len(extents), root_hash_matches_casy=True, signed_streams=hashes,
                  executable_signatures=code, launchd_present=False, dyld_present=False)
    return dict(scope="Offline 26C5035r customer volume comparison only", customer_products=products,
                media=report, app=detail, full_ipsw_checked=False, physical_handoff="HOLD",
                guest_acceptance=False, trust_policy_evaluated=False, execution_authorized=False,
                revocation_checked=False, trusted_timestamp_checked=False, boot_demonstrated=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True, help="trust_inputs original materials")
    parser.add_argument("--media", type=Path, required=True, help="four original volume receipts and AppOS")
    parser.add_argument("--source", type=Path, default=app_streams.ZBM, help="pinned decoder declarations")
    parser.add_argument("--stock", type=Path, default=inputs.APPLE)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, KeyError, TypeError, IndexError, OSError, struct.error, subprocess.SubprocessError,
            InvalidSignature, PyAsn1Error) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
