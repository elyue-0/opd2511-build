"""Compare signed OS metadata to the 26C5035r restore root without mounting either."""
import argparse
import json
from pathlib import Path
import plistlib
import struct
import subprocess

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error

from . import graph, media as customer, os_index as index, volume
from .volume import check, inputs, inventory

RESTORE = "a088dabd2a335e3587fdeda2b8e0ed2d06b434c13c35f3446601a7864b37fefb"
CONTROLS = {
    "/System/Library/CoreServices/"+n+".app/Contents/MacOS/"+n
    for n in ("Dock", "Finder", "SystemUIServer", "loginwindow")
} | {
    "/System/Applications/System Settings.app/Contents/MacOS/System Settings",
    "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
    "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
    "/System/Library/LaunchDaemons/com.apple.loginwindow.plist",
    "/System/Library/LaunchAgents/com.apple.Dock.plist",
    "/System/Library/LaunchAgents/com.apple.Finder.plist",
    "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
    "/System/Library/Frameworks/Metal.framework/Versions/A/Metal",
    "/usr/local/bin/restored_external", "/usr/libexec/kernelmanagerd",
    "/System/Library/dyld", "/System/Cryptexes", "/System/Volumes/Preboot",
    "/System/Volumes/Data", "/System/Volumes/Update", volume.VERSION,
}


def authenticated(materials, media, stock=inputs.APPLE):
    """Cross-check the original clear archive member against both signed customer identities."""
    trust = customer.trust
    doc = plistlib.loads(trust.read(stock/"BuildManifest.plist", 48 << 20, inventory.pid1.MANIFEST))
    inventory.roles(doc)
    roles = inventory.pid1.identity(doc)
    products = customer.signed_roles(doc, roles, materials, stock)
    archive = trust.archive_members(materials)
    listing = trust.read(materials/"central-index.json", 1 << 20, archive["central_inventory_sha256"])
    entry, = [e for e in json.loads(listing) if e["name"] == index.MEMBER]
    role = roles[index.ROLE]
    check(role["Info"]["Path"] == index.MEMBER == "Firmware/"+roles["OS"]["Info"]["Path"]+".mtree"
          and role["Trusted"] is True, "OS metadata role")
    raw = trust.read(media/index.ROLE, index.SIZE, index.PIN)
    digest = customer.observed(raw, entry, role["Digest"])
    return raw, dict(role=index.ROLE, member=index.MEMBER, tag="msys", bytes=len(raw), sha256=digest,
                     ticket_digest_matches_manifest=True, member_matches_digest=True,
                     customer_products=products, declare_personalize=role["Info"]["Personalize"])


def review(materials, media, stock=inputs.APPLE, image=volume.IMAGE, codec=index.CODEC):
    raw, origin = authenticated(materials, media, stock)
    db, mtree = index.unpack(raw, codec)
    del raw
    source = customer.trust.read(media/"review-full.json", 1 << 20, RESTORE)
    saved = json.loads(source)
    images = saved["images"]
    plists = {volume.DAEMONS+"/"+job["label"]+".plist" for job in saved["jobs"]}
    targets = set(images) | CONTROLS | plists
    strong, _ = graph.walk([volume.INIT], images.get, include_weak=False)
    check(len(images) == 215 and len(strong) == 57, "recovery graph drift")
    rows, counts = index.catalog(mtree, targets)
    check(counts == dict(file=317325, dir=189167, link=17288, LaunchAgents=492, LaunchDaemons=426,
                         shared_cache_names=0), "OS index counts")
    streams, stats = index.lookup(db, {r["stream"] for r in rows.values() if r["stream"]})
    paths = {}
    with volume.open_tree(image) as (tree, meta):
        check(tree.services() == saved["jobs"], "recovery job drift")
        for path in sorted(targets):
            row = rows.get(path)
            entry = paths[path] = dict(kind=row["kind"] if row else None, recovery_graph=path in images,
                                       strong_graph=path in strong, digest=None)
            if not row or not row["stream"]:
                continue
            data = None
            if path in images:
                node = tree.find(path)
                check(node is not None and node.identifier == images[path]["inode"], "recovery inode")
                data = tree.read(path, node, binary=True)
                check(len(data) == images[path]["bytes"], "recovery size")
                entry["primary_in_static_cache"] = sum("StaticTrustCache" in sl["members"]
                                                       for sl in images[path]["slices"])
            elif path in plists or path == volume.VERSION:
                data = tree.read(path, tree.find(path))
            entry["digest"] = index.compare(streams[row["stream"]], data)
    results = {}
    for name, subset in (("pid1_strong", strong), ("with_services", images)):
        files = sorted(p for p in subset if paths[p]["kind"] == "file")
        results[name] = dict(recovery_paths=len(subset), os_files=len(files),
                             match=[p for p in files if paths[p]["digest"]["all_match"]],
                             differ=[p for p in files if not paths[p]["digest"]["all_match"]])
    results["recovery_job_plists"] = {
        "match": sorted(p for p in plists if paths[p]["digest"] and paths[p]["digest"]["all_match"]),
        "differ": sorted(p for p in plists if paths[p]["digest"] and not paths[p]["digest"]["all_match"]),
        "uncataloged": sorted(plists-rows.keys()),
    }
    return dict(scope="26C5035r OS canonical metadata and recovery bytes only", origin=origin,
                archive_sha256=index.ARCHIVE, files={n.decode(): pin for n, _, pin in index.FILES},
                mtree=counts, digest_db=stats, recovery_graph_sha256=RESTORE,
                recovery_image_sha256=meta["sha256"], coverage=results, paths=paths,
                exact_os_sizes_known=False, os_image_checked=False, system_cryptex_checked=False,
                runtime_dependencies_resolved=False, guest_acceptance=False, execution_authorized=False,
                trust_policy_evaluated=False, revocation_checked=False, trusted_timestamp_checked=False,
                boot_demonstrated=False, physical_handoff="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--stock", type=Path, default=inputs.APPLE)
    parser.add_argument("--image", type=Path, default=volume.IMAGE)
    parser.add_argument("--codec", type=Path, default=index.CODEC)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, KeyError, TypeError, IndexError, OSError, struct.error, subprocess.SubprocessError,
            InvalidSignature, PyAsn1Error) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
