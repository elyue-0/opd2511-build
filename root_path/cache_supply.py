"""Check 26C5035r shared-cache paths, App dependencies and local media receipts, offline."""
import argparse
from collections import Counter
from hashlib import file_digest, sha256, sha384
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
from zlib import crc32

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error

from board_storage import window
from . import app_seal, app_streams, cache_paths as paths, media as customer, os_index, volume
from .volume import check, inputs, inventory

INDEX = "c4973fccd94b4be4f92b7c4379e07fd467ad296df6b683d314e4222f40acb4dc"
APPLE = {
    "dyld_cache_format.h": "dd6f7d9ffc5cb318988c16dbecf958d04b0c65cd9ee1892a838e374f76fd182c",
    "SharedCacheRuntime.cpp": "5edf7835d47f6b78110da10d556cd45e2ac04c04a9d1627294522dc4aca058be",
    "DyldProcessConfig.cpp": "904df8949879c2949598211cbff61d5a1e3dc8907acecc6f789e21d2cbade70e",
}
XNU = "075b568d9addea338532c8f165020169920f564d10086ab1ef12464bc351e9b2"
ICELAND = "f3fc7c4bf6a89cf730202925d114a4f3569d2a361e5d62787e7be9cefd7e8d38"
HISTORY = customer.WS/"upstream-references/iceland/evidence/full-6subsys-v15-boot.log"
OTHER = "141-86765-008.dmg.aea"


def source_paths(folder):
    header, runtime, config = [window.pinned(folder/name, pin, 160 << 10).decode()
                               for name, pin in APPLE.items()]
    xnu = window.pinned(inputs.LAB/"check-devices/xnu/bsd/vm/vm_unix.c", XNU, 256 << 10).decode()
    mac, mobile = re.findall(r"static char \*scdir_path\[\] = \{(.*?)\};", xnu, re.S)
    locations = re.findall(r'"([^"]+)"', mac)
    directory, = re.findall(r'#define MACOSX_MRM_DYLD_SHARED_CACHE_DIR\s+"([^"]+)"', header)
    table, = re.findall(r"cryptexPrefixes\[\] = \{(.*?)\};", header, re.S)
    prefixes = re.findall(r'"([^"]+)"', table)
    base, = re.findall(r'#define DYLD_SHARED_CACHE_BASE_NAME\s+"(dyld_shared_cache_)"', header)
    arch, = re.findall(r'#elif __arm64e__\s+#define ARCH_NAME\s+"([^"]+)"', runtime)
    check(arch == "arm64e" and "DYLD_SHARED_CACHE_BASE_NAME ARCH_NAME," in runtime
          and "getMacOSCachePath(cacheDirFD" in runtime and "subCacheArrayOffset" in runtime
          and "subCacheEntries[i].fileSuffix" in runtime, "dyld file selection")
    check("return MACOSX_MRM_DYLD_SHARED_CACHE_DIR;" in config and
          config.index("this->cacheDirFD = ignitionPayload.pl_shared_cache;") <
          config.index("this->syscall.open(getSystemCacheDir(process.platform), O_RDONLY, 0)"),
          "dyld directory selection")
    check(len(prefixes) == len(locations) == 3 and directory == locations[0] == "/System/Library/dyld/"
          and locations[1:] == [p.rstrip("/")+directory.rstrip("/") for p in (prefixes[0], prefixes[2])]
          and directory not in mobile, "kernel macOS locations")
    names = [p.rstrip("/")+"/"+base+arch for p in locations]
    return dict(dyld_source="dyld-1378", xnu_directories=locations, cryptex_prefixes=prefixes,
                cache_candidates=names, ignition_descriptor_possible=True,
                subcache_list_observed=False, actual_cache_resolved=False), [directory, base, *prefixes]


def reference_sizes(lines, pins):
    """Cross-check the exact block counts by role, not the rounded 'size MiB' print alone."""
    result = {}
    for role in ("OS", "SystemOS", "App"):
        uuid = pins[role]["volume_uuid"]
        prefix = f"IcelandUfs: window {role} "
        windows = [s for s in lines if s.startswith(prefix) and s.endswith("PIN MATCH uuid="+uuid)]
        check(len(windows) == 1, "Iceland window role")
        mib, = re.findall(r" size=(\d+) MiB ", windows[0])
        match = [re.search(r"vol-uuid: "+uuid+r" block size: (\d+) block count: (\d+) ", s)
                 for s in lines if "vol-uuid: "+uuid in s]
        check(len(match) == 1 and match[0], "APFS window UUID")
        size, count = map(int, match[0].groups())
        check(size == 4096 and count > 0 and int(mib) << 20 == count*size, "APFS window size")
        result[role] = count*size
    check(result["App"] == app_seal.SIZE and (sum(result.values()) + (1 << 20)) == 17466130432
          and sum("SHNGROOT v1 count=3 image_bytes=17466130432 " in s for s in lines) == 1,
          "Iceland image lengths")
    return result


def _archive(stream, length, entry, digest):
    remaining, crc, checksum = length, 0, sha384()
    while remaining:
        chunk = stream.read(min(remaining, 4 << 20))
        check(bool(chunk), "truncated member")
        checksum.update(chunk)
        crc = crc32(chunk, crc)
        remaining -= len(chunk)
    check(length == entry["size"] and crc == entry["crc32"] and checksum.digest() == digest,
          "archive receipt")


def local(folder, entry, digest, role, size, pin):
    """Check specific regular files. No image transforms or access to mount points."""
    result = dict(archive_match=False, raw_match=False)
    try:
        with inventory.regular(folder/entry["name"], entry["size"]) as (stream, length):
            _archive(stream, length, entry, digest)
            result["archive_match"] = True
    except FileNotFoundError:
        pass
    try:
        with inventory.regular(folder/(role+".raw.dmg"), size) as (stream, length):
            check(length == size and file_digest(stream, "sha256").hexdigest() == pin, "raw window pin")
            stream.seek(32)
            check(struct.unpack("<4sIQ", stream.read(16)) == (b"NXSB", 4096, size//4096),
                  "raw APFS geometry")
            result["raw_match"] = True
    except FileNotFoundError:
        pass
    return result


def supply(materials, stock, cache):
    trust = customer.trust
    doc = plistlib.loads(trust.read(stock/"BuildManifest.plist", 48 << 20, inventory.pid1.MANIFEST))
    inventory.roles(doc)
    roles = inventory.pid1.identity(doc)
    products = customer.signed_roles(doc, roles, materials, stock)
    archive = trust.archive_members(materials)
    raw = trust.read(materials/"central-index.json", 1 << 20, archive["central_inventory_sha256"])
    entries = {e["name"]: e for e in json.loads(raw)}
    pins = customer.reference()
    lines = window.pinned(HISTORY, ICELAND, 128 << 10).decode(errors="replace").split("\n")
    sizes = reference_sizes([s.strip("\r") for s in lines], pins)
    aea = roles["Cryptex1,SystemOS"]["Info"]["Path"]
    counts = Counter(r["Manifest"]["Cryptex1,SystemOS"]["Info"]["Path"] for r in doc["BuildIdentities"])
    other = Counter(r["Ap,ProductType"] for r in doc["BuildIdentities"]
                    if r["Manifest"]["Cryptex1,SystemOS"]["Info"]["Path"] == OTHER)
    check(counts == {aea: 189, OTHER: 9} and other == {"Mac18,1": 3, "Mac18,2": 3, "Mac18,5": 3},
          "SystemOS product variants")
    companions = {n.removeprefix("Firmware/"+aea) for n in entries if n.startswith("Firmware/"+aea)}
    check(companions == {".root_hash", ".trustcache"} and
          not any("dyld_shared_cache_" in n for n in entries), "unexpected SystemOS catalog")
    media = {}
    for name in ("OS", "SystemOS"):
        role = roles[customer.WINDOWS[name][0]]
        member = role["Info"]["Path"]
        entry = entries[member]
        check(member.endswith(".dmg.aea") and "/" not in member and entry["size"] == entry["compressed"]
              and role["Info"]["HashMethod"] == "sha2-384" and len(role["Digest"]) == 48,
              "archive identity")
        raw_pin = pins[name]["image_sha256"]
        state = local(cache, entry, role["Digest"], name, sizes[name], raw_pin)
        media[name] = dict(member=member, zip_payload_bytes=entry["compressed"],
                           reference_raw_bytes=sizes[name], reference_raw_sha256=raw_pin, **state)
    return dict(products=products, systemos_identity_count=dict(counts), other_products=dict(other),
                other_member=OTHER, other_payload_bytes=entries[OTHER]["compressed"],
                systemos_companions=sorted(companions), direct_cache_member=False,
                selected=media, prior_app_bytes=sizes["App"],
                missing_archive_payload=sum(v["zip_payload_bytes"] for v in media.values()
                                            if not v["archive_match"]),
                missing_reference_raw=sum(v["reference_raw_bytes"] for v in media.values()
                                          if not v["raw_match"]),
                systemos_coverage_of_libraries=None, cache_observed=False)


def review(materials, media, stock=inputs.APPLE, cache=None, source=app_streams.ZBM,
           image=volume.IMAGE, apple_source=None):
    from pid1_trace import boot_config
    resources = supply(materials, stock, cache or stock)
    evidence, selected = source_paths(apple_source or media/"dyld-1378")
    prior = json.loads(window.pinned(media/"canonical.json", INDEX, 1 << 20))
    check(prior["paths"][volume.INIT]["digest"]["all_match"]
          and not prior["paths"][volume.LOADER]["digest"]["all_match"], "OS comparison")
    files, binaries = paths.app_inventory(media, source)
    images = {p: paths.imports(files[p], p) for p in sorted(binaries)}
    jobs = paths.agents(files, binaries)
    subset = {r["program"][len(paths.APP):]: images[r["program"][len(paths.APP):]] for r in jobs.values()}
    with volume.open_tree(image) as (tree, _):
        cfg, receipt = boot_config.extract(tree.read(volume.INIT, tree.find(volume.INIT), binary=True))
        boot = paths.bootstrap(cfg, jobs)
        boot["recovery_config_sha256"] = receipt["config_sha256"]
        evidence["recovery_literals"] = paths.literals(
            tree.read(volume.LOADER, tree.find(volume.LOADER), binary=True), selected)
    _, mtree = os_index.unpack(inputs.regular(media/os_index.ROLE, os_index.SIZE))
    targets = {name for row in images.values() for _, name in row["dependencies"]}
    probes = {paths.APP, paths.OS, paths.APP+paths.LA, paths.APP+paths.LD,
              "/System/Volumes/Preboot", *evidence["cache_candidates"]}
    rows, counts = os_index.catalog(mtree, paths.prefixes(targets | probes))
    check(counts["shared_cache_names"] == 0, "unexpected OS cache")
    summary, dependencies = paths.classify(images, rows, files)
    user_summary, _ = paths.classify(subset, rows, files)
    check(summary["required_os_kinds"] == {"link_ancestor": 14, "uncataloged": 44, "file": 1}
          and dependencies[volume.LOADER]["os"] == {"kind": "file"}
          and summary["app_direct_files"] == 0 and summary["weak_only"] == 23, "App path coverage")
    evidence.update(mtree={p: paths.placement(p, rows) for p in sorted(probes)},
                    os_names=counts["shared_cache_names"], app_names=0,
                    app_staged_regular_files=sum(p.startswith(paths.STAGE+"/") for p in files))
    return dict(scope="26C5035r offline direct path and member inventory", media=resources,
                search=evidence, launchd=boot, app_agents=jobs, agent_coverage=user_summary,
                app_coverage=summary, app_dependencies=dependencies, safari=images[paths.SAFARI],
                process_execution_observed=False, guest_acceptance=False, systemos_mounted=False,
                desktop_demonstrated=False, cache_paths_resolved=False, execution_authorized=False,
                physical_handoff="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", required=True, type=Path)
    parser.add_argument("--media", required=True, type=Path)
    parser.add_argument("--stock", type=Path, default=inputs.APPLE)
    parser.add_argument("--cache", type=Path, help="Only named local files, defaults to --stock")
    parser.add_argument("--source", type=Path, default=app_streams.ZBM)
    parser.add_argument("--image", type=Path, default=volume.IMAGE)
    parser.add_argument("--apple-source", type=Path)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, OSError, KeyError, TypeError, IndexError, struct.error, subprocess.SubprocessError,
            PyAsn1Error, InvalidSignature) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
