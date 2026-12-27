"""Read-only cross-check for 26C5035r global tickets and the saved recovery experiment."""
import argparse
from hashlib import sha256, sha384
import json
from pathlib import Path
import plistlib
import struct

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error
from pyasn1.type import char, univ

from . import image4
from .materials import MEMBERS, MODELS, anchors, archive_members, check, inventory, member, read

pid1 = inventory.pid1
CODE_REPORT = "48d0cc41272346588c6be588ee10f281febe318187d501dbbd998b4fbf64db23"
CACHES = {
    "StaticTrustCache": ("trst", 18568),
    "Ap,BaseSystemTrustCache": ("bstc", 1108),
    "Cryptex1,SystemTrustCache": ("trcs", 144),
    "Cryptex1,AppTrustCache": ("trca", 87),
}
RESTORE = {"RestoreTrustCache": "rtsc", "RestoreRamDisk": "rdsk", "RestoreKernelCache": "rkrn"}


def _cache(raw, role):
    """Inspect immutable original IM4P octets. No bundling, conversion or additional entries."""
    check(role in CACHES, "unknown customer cache role")
    member(raw, role)
    tag, count = CACHES[role]
    parts = image4.der(raw)
    check(parts.tagSet == univ.Sequence.tagSet and len(parts) == 4 and
          all(parts[i].tagSet == char.IA5String.tagSet and str(parts[i]) == name
              for i, name in enumerate(("IM4P", tag, "1"))) and
          parts[3].tagSet == univ.OctetString.tagSet, "cache envelope")
    data = bytes(parts[3])
    version, uid, n = struct.unpack_from("<I16sI", data)
    check(version == 2 and n == count and len(data) == 24 + n*24, "cache shape")
    rows = tuple(struct.iter_unpack("<20sBBBB", data[24:]))
    check(all(a[0] < b[0] for a, b in zip(rows, rows[1:])) and
          all(kind in (1, 2) and flags in (0, 1, 2) and reserved == 0
              for _, kind, flags, _, reserved in rows), "cache order or entry metadata")
    return rows, dict(tag=tag, module_version=version, uuid=uid.hex(), entries=count,
                      member_sha256=sha256(raw).hexdigest(), module_bytes=len(data),
                      module_sha256=sha256(data).hexdigest())


def cache_entries(raw, role="StaticTrustCache"):
    """Return read-only (CDHash, type, flags, category, reserved) tuples for cross-comparison."""
    return _cache(raw, role)[0]


def compare_static_module(observed, im4p):
    """Check a separately observed plain module against the locked customer cache.

    Performs byte identity only. This diagnostic never accepts a boot policy,
    constructs a segment, writes a module or authorizes any kind of loading.
    """
    _, report = _cache(im4p, "StaticTrustCache")
    check(isinstance(observed, bytes) and len(observed) == report["module_bytes"] and
          sha256(observed).hexdigest() == report["module_sha256"] and
          observed == bytes(image4.der(im4p)[3]), "unconfirmed plain static module")
    return dict(module_sha256=report["module_sha256"], byte_identity=True, execution_authorized=False)


def membership(raw, role, code):
    rows, result = _cache(raw, role)
    index = {e[0]: (i, e[1:]) for i, e in enumerate(rows)}
    hits = {}
    for path, slices in code["files"].items():
        matches = {}
        for s in slices:
            digest = bytes.fromhex(s["code_directory_sha256"])[:20]
            if digest in index:
                i, meta = index[digest]
                check(meta == (2, 0, 2, 0), "unexpected matching cache metadata")
                matches[s["cpu_subtype"]] = i
        hits[path] = matches
    return result | dict(recovery_code_rows=hits)


def identities(doc, model):
    result = []
    for idx, variant, behavior in ((model.erase, "Customer Erase Install (IPSW)", "Erase"),
                                   (model.update, "Customer Upgrade Install (IPSW)", "Update"),
                                   (model.customer, "macOS Customer", "Erase")):
        row = doc["BuildIdentities"][idx]
        check(row["Info"]["DeviceClass"] == model.device and row["Ap,ProductType"] == model.product and
              row["Info"]["Variant"] == variant and row["Info"]["RestoreBehavior"] == behavior and
              int(row["ApChipID"], 16) == model.chip and int(row["ApBoardID"], 16) == model.board and
              int(row["ApSecurityDomain"], 16) == 1, "identity mismatch")
        if model.device == "vma2macosap":
            check(row["Info"]["Ap,VM"] == "0x01" and row["Info"]["VirtualMachineMinCPUCount"] == 2 and
                  row["Info"]["VirtualMachineMinMemorySizeMB"] == 4096 and
                  row["Info"]["VirtualMachineMinHostOS"] == "13.0.0", "VirtualMac profile")
        manifest = row["Manifest"]
        if idx == model.customer:
            check(RESTORE.keys().isdisjoint(manifest), "unexpected recovery roles in customer identity")
        else:
            for key in RESTORE:
                info = manifest[key]["Info"]
                check(info["Personalize"] is True and manifest[key]["Trusted"] is True and
                      info["IsLoadedByiBoot"] is (key == "RestoreTrustCache"), "restore role declarations")
        result.append(row)
    return result


def coverage(doc, model, roots, materials, original):
    erase, update, customer = identities(doc, model)
    signed = {}
    tickets = {}
    for family, anchor in roots.items():
        name = model.prefix + family + ".im4m"
        objects, row = image4.ticket(materials[name], model, family, anchor, customer)
        check(objects.keys().isdisjoint(signed), "ambiguous object code across tickets")
        signed.update(objects)
        tickets[family] = row

    for role, (tag, _) in CACHES.items():
        payload = customer["Manifest"][role]
        check(payload["Info"]["Personalize"] is True and
              payload["Info"]["Path"] == MEMBERS[role]["path"] and
              sha384(materials[role]).digest() == payload["Digest"] == signed[tag], "signed role mismatch")
    check(signed["krnl"] == customer["Manifest"]["KernelCache"]["Digest"] and
          (signed["krnl"] == original["KernelCache"]["Digest"]) is (model.product == "Mac17,11"),
          "kernel role mismatch")

    recovery = {}
    for role, tag in RESTORE.items():
        current = erase["Manifest"][role]
        newer = update["Manifest"][role]
        check(tag not in signed and current["Digest"] not in signed.values() and
              newer["Digest"] not in signed.values(), "unexpected recovery digest or role in customer tickets")
        recovery[role] = dict(fourcc=tag, path=current["Info"]["Path"],
                              same_digest_as_mac17_erase_manifest=current["Digest"] == original[role]["Digest"],
                              update_matches_mac17_erase_manifest=newer["Digest"] == original[role]["Digest"],
                              erase_personalize=current["Info"]["Personalize"],
                              signed_by_inspected_tickets=False)
    requirements = {k: v for k, v in customer["Info"].items() if k.startswith("VirtualMachineMin")}
    return dict(chip=hex(model.chip), board=hex(model.board), device=model.device,
                virtual_machine_requirements=requirements, customer_caches_personalize_declared=True,
                erase_identity=model.erase, update_identity=model.update, customer_identity=model.customer,
                global_tickets=tickets, recovery_roles=recovery, kernel_role=customer["Manifest"]["KernelCache"]["Info"]["Path"],
                stock_im4p_matches_customer_krnl_digest=signed["krnl"] == original["KernelCache"]["Digest"])


def review(material_dir, stock, code_report, restore_cache, chain):
    from .runtime import capture
    from offline.root_contract import restore_code

    archive = archive_members(material_dir)
    manifest = plistlib.loads(read(stock/"BuildManifest.plist", 48 << 20, pid1.MANIFEST))
    inventory.roles(manifest)
    original = pid1.identity(manifest)
    source = read(stock/"kernel.im4p", 32709948, "66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720")
    check(sha384(source).digest() == original["KernelCache"]["Digest"], "wrong kernel member")
    del source
    roots = anchors(stock)
    materials = {n: read(material_dir/n, lock["size"], lock["sha256"]) for n, lock in MEMBERS.items()}
    reports = {m.product: coverage(manifest, m, roots, materials, original) for m in MODELS}

    code = json.loads(read(code_report, 16384, CODE_REPORT))
    recovery = read(restore_cache, 23323, inventory.COMPANION_SHA)
    index, uid = restore_code.cache(recovery)
    check(code["origin"] == pid1.ram.RESTORE and code["cache_uuid"] == uid and
          code["cache_sha256"] == inventory.COMPANION_SHA and
          sha384(recovery).digest() == original["RestoreTrustCache"]["Digest"], "recovery identity")
    for slices in code["files"].values():
        for row in slices:
            cd = bytes.fromhex(row["code_directory_sha256"])
            check(row["cms_signature_and_path"] is True and index[(cd[:20], 2, 0)] == row["cache_row"],
                  "saved code evidence mismatch")
    caches = {n: membership(materials[n], n, code) for n in CACHES}
    guests = {p: capture(chain, p) for p in ("native19", "scaled24")}
    return dict(build=manifest["ProductBuildVersion"], manifest_sha256=pid1.MANIFEST, archive=archive,
                recovery_code_report_sha256=CODE_REPORT, recovery_cache_sha256=inventory.COMPANION_SHA,
                customer_cache_inputs=caches, identities=reports, saved_guests=guests,
                scope="Pinned host evidence and ArmVirt RAM log replay only. No native Image4 policy evaluation.",
                full_ipsw_verified=False, trusted_timestamp_verified=False, revocation_checked=False,
                recovery_ticket_verified=False, guest_kernel_binding_verified=False, guest_cache_load_observed=False,
                boot_demonstrated=False, execution_authorized=False, physical_handoff="HOLD")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--materials", type=Path, dest="material_dir", required=True)
    cli.add_argument("--stock", type=Path, default=pid1.inputs.APPLE)
    cli.add_argument("--code-report", type=Path, default=pid1.inputs.LAB/"restore-code-I0AZih3n.json")
    cli.add_argument("--restore-cache", type=Path,
                     default=pid1.inputs.LAB/"restore-inputs-jMztvhRm"/Path(inventory.COMPANION).name)
    cli.add_argument("--chain", type=Path, default=pid1.ROOT/"chain")
    try:
        result = review(**vars(cli.parse_args()))
    except (InvalidSignature, PyAsn1Error, ValueError, OSError, KeyError, IndexError, struct.error) as exc:
        cli.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
