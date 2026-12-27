"""Join all 26C5035r installation identities to the saved ZIP directory and APFS receipts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import plistlib

from . import apfs_roles, boot_files, clear_inputs, volume
from .apfs_roles import check, inputs, inventory, pinned
from .mount_sample import REGISTRY

CLEAR = "fc9b02f57153f781c9abd152c1a3f79575107fc95a939a3a1d035925665506f7"
VARIANTS = {
    "Customer Erase Install (IPSW)": ("erase", "Erase"),
    "Customer Upgrade Install (IPSW)": ("update", "Update"),
    "macOS Customer": ("customer", "Erase"),
}
DISK, CACHE, KERNEL = "RestoreRamDisk", "RestoreTrustCache", "RestoreKernelCache"
IMAGES = {"OS", "BaseSystem", "Cryptex1,SystemOS", "Cryptex1,AppOS", "Cryptex1,RosettaOS"}


def identity(entry):
    digest = entry["Digest"]
    check(type(digest) is bytes and len(digest) == 48, "manifest component digest")
    return entry["Info"]["Path"], digest.hex()


def install_set(row):
    variant = row["Info"]["Variant"]
    check(variant in VARIANTS, "unreviewed installation variant")
    kind, behavior = VARIANTS[variant]
    check(row["Info"]["RestoreBehavior"] == behavior, "variant behavior")
    records = row["Manifest"]
    required = {DISK, CACHE, KERNEL}
    if kind == "customer":
        check(required.isdisjoint(records), "recovery role in customer identity")
    else:
        check(required <= records.keys() and all(records[role]["Info"]["Personalize"] is True
              and records[role]["Trusted"] is True for role in required), "recovery declarations")
        disk, _ = identity(records[DISK])
        check(identity(records[CACHE])[0] == "Firmware/" + disk + ".trustcache", "restore cache pairing")
    return kind


def compare_triple(group):
    check(set(group) == set(x[0] for x in VARIANTS.values()), "missing installation variant")
    e, u, c = [group[k] for k in ("erase", "update", "customer")]
    check(e["hardware"] == u["hardware"] == c["hardware"], "board mismatch")
    check(e["normal"] == u["normal"] == c["normal"] and e["restore"] == u["restore"] and
          e["normal"][0] == e["restore"][0] and e["normal"][1] != e["restore"][1], "kernel roles")
    check(e["common"] == u["common"] == c["common"] and IMAGES <= c["common"].keys(),
          "shared media identity")
    for key in (DISK, CACHE):
        check(all(a != b for a, b in zip(e[key], u[key], strict=True)), "aliased restore member")


def matrix(doc, entries, received):
    by_model, declarations, counts = {}, {}, Counter()
    for row in doc["BuildIdentities"]:
        product, manifest = row["Ap,ProductType"], row["Manifest"]
        group = by_model.setdefault(product, {})
        kind = install_set(row)
        check(kind not in group, "duplicate variant")
        common = {}
        for role, rec in manifest.items():
            if ".dmg" not in rec["Info"].get("Path", ""):
                continue
            name, digest = identity(rec)
            check(name in entries, "component absent from ZIP directory")
            check(declarations.setdefault(name, (role, digest)) == (role, digest), "member role drift")
            counts[name, kind] += 1
            if role not in (DISK, CACHE):
                common[role] = (name, digest)
        info = group[kind] = dict(hardware=(row["Info"]["DeviceClass"], row["ApBoardID"], row["ApChipID"]),
                                  normal=identity(manifest["KernelCache"]), common=common)
        if kind != "customer":
            info["restore"] = identity(manifest[KERNEL])
            info.update({k: identity(manifest[k]) for k in (DISK, CACHE)})
    check(set(by_model) == set(doc["SupportedProductTypes"]) and len(by_model) == 66, "product set")
    for group in by_model.values():
        compare_triple(group)
    files = {k for k in entries if k.endswith((".dmg", ".dmg.aea"))}
    check(len(files) == 9 and files == {k for k in declarations if not k.startswith("Firmware/")}
          and len(declarations) == len({d for _, d in declarations.values()}) == 27,
          "image or companion inventory")

    def role(name):
        key, digest = declarations[name]
        size = entries[name]["size"]
        local = received.get(key)
        measured = bool(local and local.get("member") == name)
        check(not measured or local["bytes"] == size, "prior measurement size")
        return dict(role=key, member=name, bytes=size, manifest_digest=digest,
                    measured_sha256=local["sha256"] if measured else None)

    images = {}
    for name in sorted(files):
        counts_here = {kind: counts[name, kind] for kind, _ in VARIANTS.values()}
        companions = [role(n) for n in sorted(declarations) if n.startswith("Firmware/"+name+".")]
        check(companions and all(counts[r["member"], k] == n for r in companions
              for k, n in counts_here.items()), "companion identity coverage")
        images[name] = dict(**role(name), variants=counts_here, companions=companions)
    check({r["role"] for r in images.values() if r["measured_sha256"]} == {DISK, "Cryptex1,AppOS"},
          "local image binding")
    normal = {g["customer"]["normal"] for g in by_model.values()}
    restore = {g["erase"]["restore"] for g in by_model.values()}
    check(len(normal) == len(restore) == 14 and normal.isdisjoint(restore), "kernel identity groups")
    return images


def file_evidence(clear, registry, boot):
    restore, app = (registry["fixtures"][k] for k in ("restore", "app"))
    result = {}
    for row, role in ((restore, "RestoreAPFS"), (app, "Cryptex1,AppOS")):
        raw = clear["inputs"][role]
        sb = row["volume"]
        check(row["sha256"] == raw["sha256"] and raw["bytes"] == row["block_count"]*row["block_size"]
              and sb["unencrypted"] and sb["role"] == 0 and not sb["snapshots"] and
              sb["volume_group"] is None and not row["preboot_volume_present"], "fixture binding")
        result[role] = {k: sb[k] for k in ("uuid", "role", "name", "files", "directories", "symlinks")}
        result[role].update(bytes=raw["bytes"], sha256=raw["sha256"])
    check(restore["release_type"] == "Restore" and boot["source"]["sha256"] == restore["sha256"]
          and not (app["launchd_present"] or app["dyld_present"] or app["system_version_present"]),
          "root role evidence")
    files = boot["boot_files"]
    check(set(files["files"]) == boot_files.SYSTEM and volume.INIT in files["measured_matches"]
          and volume.LOADER in files["different"] and not files["exact_sizes_attested"] and
          not files["accepted_as_root"], "installed file sample")
    return dict(fixtures=result, release_type=restore["release_type"],
                absent=files["absent"], different=files["different"], matches=files["measured_matches"],
                recovery_logical_bytes={k: r.get("bytes") for k, r in files["files"].items()},
                customer_file_sizes_attested=False, root_accepted=False)


def review(media, materials, stock=inputs.APPLE):
    from trust_inputs import materials as trust
    doc = plistlib.loads(pinned(stock/"BuildManifest.plist", inventory.pid1.MANIFEST, 48 << 20))
    check(doc["ProductBuildVersion"] == "26C5035r", "build")
    digest = trust.archive_members(materials)["central_inventory_sha256"]
    entries = {r["name"]: r for r in json.loads(pinned(materials/"central-index.json", digest, 1 << 20))}
    clear = json.loads(pinned(media/"clear-inputs.json", CLEAR))
    registry = json.loads(pinned(media/"apfs-roles.json", REGISTRY))
    boot = json.loads(pinned(media/"boot-files.json", apfs_roles.BOOT))
    images = matrix(doc, entries, clear["inputs"])
    # Metadata only. Surface any newly named plain candidates without opening or accepting them.
    pending = []
    for folder in (stock, media, clear_inputs.RECEIPT.parent, clear_inputs.RAMDISK.parent):
        for name, row in images.items():
            if name.endswith(".dmg.aea") or row["measured_sha256"]:
                continue
            try:
                info = (folder/name).lstat()
            except FileNotFoundError:
                continue
            pending.append(dict(name=name, bytes=info.st_size))
    return dict(build=doc["ProductBuildVersion"], products=len(doc["SupportedProductTypes"]),
                identities=len(doc["BuildIdentities"]), images=images,
                kernel_member_names_with_distinct_roles=14, pending_named_candidates=pending,
                archived_evidence=file_evidence(clear, registry, boot), archive_payloads_opened=False,
                new_media_verified=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--materials", type=Path, required=True)
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
