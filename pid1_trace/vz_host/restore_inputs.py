"""Read-only 26C5035r VirtualMac2,1 input inventory for Python 3.11+ on macOS or Linux."""
import argparse
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import plistlib
import stat
import sys
from zipfile import BadZipFile, ZipFile

# Two public firmware lists report this transport checksum. No Apple acceptance is inferred.
ARCHIVE = "1f372fa17c2a6c7e10fd135213b928028e9fbe73d54b949deb6c04bea57c93fa"
EXTENT = 27_206_093_542
MANIFEST = "58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a"
INDEX = "6982ab4ff711ab293b536fc37f89b670433c26743c05c6be72e990dcc8e4cb58"
MANIFEST_BYTES = 36_512_180
INDEX_BYTES = 252_403
MODEL = "VirtualMac2,1"
VARIANTS = {
    65: ("Customer Erase Install (IPSW)", "Erase", "141-22079-021.dmg", 31, 28),
    131: ("Customer Upgrade Install (IPSW)", "Update", "141-22092-021.dmg", 31, 28),
    197: ("macOS Customer", "Erase", None, 21, 20),
}
PAIRS = {("DeviceTree", "RestoreDeviceTree"), ("AppleLogo", "RestoreLogo"),
         ("KernelCache", "RestoreKernelCache")}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


@contextmanager
def regular(path, length):
    """Pin the open file, including identity and modification times, for the entire review."""
    def identity(s):
        need(stat.S_ISREG(s.st_mode) and s.st_size == length, "wrong size or nonregular input")
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

    expected = identity(path.lstat())
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        need(identity(os.fstat(fd)) == expected, "input changed on open")
        yield stream
        need(identity(os.fstat(fd)) == expected == identity(path.lstat()), "input changed during read")


def recorded(path, size, pin):
    with regular(path, size) as stream:
        data = stream.read(size + 1)
        need(len(data) == size and sha256(data).hexdigest() == pin, "saved input drift")
        return data


def index_bytes(archive):
    rows = []
    for m in archive.infolist():
        need(m.orig_filename == m.filename and not (m.flag_bits & 1), "unexpected member flags or name")
        rows.append(dict(name=m.filename, size=m.file_size, compressed=m.compress_size,
                         crc32=m.CRC, offset=m.header_offset))
    return json.dumps(rows).encode()


def zip_inputs(stream):
    """Read only the manifest after file size and whole-file checksum have matched."""
    with ZipFile(stream) as archive:
        raw = index_bytes(archive)
        need(sha256(raw).hexdigest() == INDEX, "IPSW directory mismatch")
        info = archive.getinfo("BuildManifest.plist")
        need(info.file_size == MANIFEST_BYTES and info.compress_size == 1_809_038, "manifest size")
        with archive.open(info) as manifest:
            data = manifest.read(MANIFEST_BYTES + 1)
        return raw, data


def complete(path):
    with regular(path, EXTENT) as stream:
        actual = file_digest(stream, "sha256").hexdigest()
        need(actual == ARCHIVE, "whole IPSW differs from published transport checksum")
        stream.seek(0)
        raw, data = zip_inputs(stream)
        return review(raw, data) | dict(mode="WHOLE_ARCHIVE_MATCH", measured_ipsw_sha256=actual)


def variant(row, slot, entries):
    title, behavior, disk, count, unique = VARIANTS[slot]
    info = row["Info"]
    need((row["Ap,ProductType"], info["DeviceClass"], row["ApChipID"], row["ApBoardID"],
          info["Ap,VM"], info["Variant"], info["RestoreBehavior"]) ==
         (MODEL, "vma2macosap", "0xFE00", "0x20", "0x01", title, behavior), "identity or variant")
    need((info["VirtualMachineMinCPUCount"], info["VirtualMachineMinMemorySizeMB"],
          info["VirtualMachineMinHostOS"]) == (2, 4096, "13.0.0"), "unsupported manifest floors")
    roles = row["Manifest"]
    grouped = {}
    for role, entry in roles.items():
        member, digest = entry["Info"]["Path"], entry["Digest"]
        need(member in entries and type(digest) is bytes and len(digest) == 48, "member declaration")
        grouped.setdefault(member, {})[role] = digest
    need((len(roles), len(grouped)) == (count, unique), "role or member count")
    repeated = {tuple(sorted(v)) for v in grouped.values() if len(v) > 1}
    need(repeated == (PAIRS if disk else {("DeviceTree", "RestoreDeviceTree")}) and
         all(len(set(v.values())) == len(v) for v in grouped.values()), "distinct digests for shared paths")
    need(roles["KernelCache"]["Info"]["Path"] == "kernelcache.release.vma2", "wrong kernel family")
    restore = {"RestoreRamDisk", "RestoreTrustCache", "RestoreKernelCache"}
    if disk:
        need(restore <= roles.keys() and
             all(roles[k]["Trusted"] is True and roles[k]["Info"]["Personalize"] is True for k in restore),
             "missing install role or personalization")
        need(roles["RestoreRamDisk"]["Info"]["Path"] == disk and
             roles["RestoreTrustCache"]["Info"]["Path"] == "Firmware/" + disk + ".trustcache",
             "wrong disk or trust-cache companion")
    else:
        need(restore.isdisjoint(roles), "customer profile unexpectedly declares install roles")
    return set(grouped), dict(index=slot, variant=title, member_count=unique, role_count=count,
                              restore_disk=disk, shared_paths=[list(pair) for pair in sorted(repeated)])


def review(raw, data):
    need(sha256(raw).hexdigest() == INDEX and sha256(data).hexdigest() == MANIFEST, "input identity")
    records, manifest = json.loads(raw), plistlib.loads(data)
    entries = {r["name"]: r for r in records}
    need(len(records) == len(entries) == 1801 and
         (manifest["ProductVersion"], manifest["ProductBuildVersion"]) == ("27.3", "26C5035r"),
         "release or directory drift")
    rows = manifest["BuildIdentities"]
    need(len(rows) == 198 and [i for i, row in enumerate(rows) if row["Ap,ProductType"] == MODEL]
         == list(VARIANTS), "VirtualMac slots")
    names, variants = set(), []
    for slot in VARIANTS:
        members, details = variant(rows[slot], slot, entries)
        names.update(members)
        variants.append(details)
    need(len(names) == 30, "VirtualMac member union")
    return dict(mode="SAVED_INDEX_ONLY",
                build="26C5035r", product=MODEL, indexed_members=len(entries), identity_count=len(rows),
                virtual_mac_members=len(names), virtual_mac_roles=sum(r["role_count"] for r in variants),
                distinct_packed_bytes=sum(entries[n]["compressed"] for n in names), variants=variants,
                manifest_sha256=MANIFEST, index_sha256=INDEX, expected_ipsw_bytes=EXTENT,
                catalog_sha256=ARCHIVE, measured_ipsw_sha256=None, apple_authorization_evaluated=False,
                runtime_model_verified=False, restore_started=False, pid1="HOLD", physical_handoff="HOLD")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ipsw", type=Path, help="existing local full archive, one sequential checksum pass")
    mode.add_argument("--saved", nargs=2, type=Path, metavar=("CENTRAL_INDEX", "BUILD_MANIFEST"))
    args = cli.parse_args()
    if args.saved:
        idx, manifest = args.saved
        report = review(recorded(idx, INDEX_BYTES, INDEX), recorded(manifest, MANIFEST_BYTES, MANIFEST))
    else:
        report = complete(args.ipsw)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, BadZipFile, plistlib.InvalidFileException) as error:
        sys.exit("Restore input check stopped. " + (str(error) if type(error) is ValueError else type(error).__name__))
