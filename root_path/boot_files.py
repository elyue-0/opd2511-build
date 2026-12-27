"""Compare a small fixed set of exported system files to the signed 26C5035r OS index."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import stat

from . import os_index, volume
from .volume import check

SYSTEM = {
    volume.VERSION, volume.INIT, volume.LOADER, volume.PROXY, "/usr/libexec/kernelmanagerd",
    "/System/Library/Kernels/kernel",
    *("/usr/lib/system/libsystem_" + kind + ".dylib" for kind in ("kernel", "platform", "pthread")),
    *(volume.DAEMONS + "/com.apple." + service + ".plist"
      for service in ("kernelmanagerd", "syslogd", "WindowServer", "loginwindow")),
    "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
    "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
}
# Check just the catalog. These names can refer to a different volume or a generated object.
OTHER = {
    "/System/Library/KernelCollections/BootKernelExtensions.kc",
    "/System/Library/KernelCollections/SystemKernelExtensions.kc",
    "/System/Library/CoreServices/boot.efi",
    "/System/Library/Caches/com.apple.kext.caches/Startup/kernelcache",
}
VERSION = ("macOS", "27.3", "26C5035r")
VERSION_KEYS = ("ProductName", "ProductVersion", "ProductBuildVersion")


def version(data):
    doc = plistlib.loads(data)
    check(isinstance(doc, dict) and all(isinstance(doc.get(k), str) for k in VERSION_KEYS),
          "SystemVersion structure")
    release = doc.get("ReleaseType")
    check(release is None or isinstance(release, str), "ReleaseType")
    return dict(product_build_matches=tuple(doc[k] for k in VERSION_KEYS) == VERSION,
                declares_restore=release == "Restore", release_type_present=release is not None)


@contextmanager
def directory(path):
    """No symlinks at any level, including paths above the chosen export."""
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in Path(os.path.abspath(path)).parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def exported(fd, path):
    """Open the fixed relative path under a directory descriptor, never enumerating other files."""
    check(path in SYSTEM, "outside the boot file selection")
    parts = volume.path_parts(path)
    current = os.dup(fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH, dir_fd=current)
            os.close(current)
            current = child
        anchor = os.open(parts[-1], os.O_NOFOLLOW | os.O_PATH, dir_fd=current)
    except FileNotFoundError:
        return None
    finally:
        os.close(current)
    try:
        before = os.fstat(anchor)
        limit = (1 if path.endswith(".plist") else 96) << 20
        check(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit and before.st_nlink == 1,
              "expected one bounded plain file " + path)
        with open(f"/proc/self/fd/{anchor}", "rb", buffering=0) as reader:
            check(os.path.samestat(before, os.fstat(reader.fileno())), "file reference changed")
            header = reader.read(4)
            check(header != b"AEA1", "encrypted input excluded")
            data = header + reader.read(limit + 1 - len(header))
        after = os.fstat(anchor)
        check(len(data) == before.st_size == after.st_size and
              before.st_ctime_ns == after.st_ctime_ns and before.st_mtime_ns == after.st_mtime_ns,
              "export changed during read")
        return data
    finally:
        os.close(anchor)


def compare(streams, read):
    """Each measurement is padded. Even a full match cannot establish exact length or a seal."""
    check(streams.keys() == SYSTEM, "selected streams")
    files, matches, missing, different = {}, [], [], []
    info = None
    for path in sorted(SYSTEM):
        data = read(path)
        rows = streams[path]
        detail = os_index.compare(rows, data)
        output = files[path] = dict(os_padded_bytes=detail["padded_bytes"], segments=len(rows))
        if data is None:
            missing.append(path)
            continue
        if path == volume.VERSION:
            info = version(data)
        output.update(bytes=len(data), sha256=sha256(data).hexdigest(),
                      segments_compared=detail["compared_segments"],
                      segments_matched=detail["matching_segments"],
                      matches_padded_measurements=detail["all_match"])
        (matches if detail["all_match"] else different).append(path)
    complete = not missing and not different and info["product_build_matches"] and not info["declares_restore"]
    return dict(files=files, version=info, measured_matches=matches, absent=missing, different=different,
                sample_matches=complete, exact_sizes_attested=False, system_seal_checked=False,
                system_cryptex_checked=False, accepted_as_root=False, boot_authorized=False)


def review(materials, media, export=None):
    from . import canonical
    raw, origin = canonical.authenticated(materials, media)
    db, mtree = os_index.unpack(raw)
    rows, _ = os_index.catalog(mtree, SYSTEM | OTHER)
    check(rows.keys() == SYSTEM and all(r["kind"] == "file" for r in rows.values()),
          "reassess OS catalog paths")
    ids = {r["stream"] for r in rows.values()}
    check(len(ids) == len(SYSTEM), "unexpected shared stream")
    selected, _ = os_index.lookup(db, ids)
    streams = {path: selected[row["stream"]] for path, row in rows.items()}
    del db, mtree, raw
    if export is None:
        with volume.open_tree() as (tree, meta):
            def recovery(path):
                node = tree.find(path)
                if node is None:
                    return None
                return tree.read(path, node, binary=not path.endswith(".plist"))
            result = compare(streams, recovery)
        context = dict(kind="pinned_restore_apfs", label=meta["label"], volume_uuid=meta["volume_uuid"],
                       apfs_role=meta["role"], sha256=meta["sha256"])
        check(result["version"]["declares_restore"] and not result["sample_matches"],
              "restore control was not rejected")
    else:
        with directory(export) as fd:
            result = compare(streams, lambda path: exported(fd, path))
        context = dict(kind="plain_directory", apfs_role=None, volume_uuid=None)
    return dict(target_build=VERSION[2], source=context, origin=origin, os_catalog_absent=sorted(OTHER),
                boot_files=result, physical_handoff="HOLD", trust_policy_evaluated=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", required=True, type=Path)
    parser.add_argument("--media", required=True, type=Path)
    parser.add_argument("--export", type=Path, help="dedicated local directory of already exported files")
    parser.add_argument("--require-sample", action="store_true", help="exit 2 on incomplete or mismatched files")
    args = parser.parse_args()
    receipt = review(args.materials, args.media, args.export)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    if args.require_sample and not receipt["boot_files"]["sample_matches"]:
        raise SystemExit(2)
