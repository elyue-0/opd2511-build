"""Offline file inventory for the already reviewed macOS 27.3 Erase build.

From build-ci run python3 -B -m offline.root_contract.inventory --ramdisk FILE
with optional --receipt META, --ipsw FILE, --companion FILE or --restore-kernel FILE. Reads
regular files only. No extraction to disk, personalization, trust-cache parsing,
signature handling, or boot. Matching a manifest role is file provenance only.
"""
import argparse
import binascii
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import stat
import zipfile

from offline.root_contract import pid1

check = pid1.check
TYPES = {"KernelCache": "krnl", "RestoreKernelCache": "rkrn",
         "RestoreRamDisk": "rdsk", "RestoreTrustCache": "rtsc"}
LIMITS = {"KernelCache": 128 << 20, "RestoreKernelCache": 128 << 20,
          "RestoreRamDisk": 512 << 20, "RestoreTrustCache": 64 << 20}
KERNEL = "kernelcache.release.mac17j"
RECEIPT_SHA = "1df005852e945bf0381d287c57d32b15573f555199b21c569e9f1025b02a8d66"
COMPANION_SHA = "a4f40c7897ae30aefdcce74a0444bd27918dbe79eea0c5e244ce7c46d22634f0"
RAMDISK = "141-22079-021.dmg"
COMPANION = "Firmware/" + RAMDISK + ".trustcache"


def roles(doc):
    check(doc["ProductVersion"] == "27.3" and "Mac17,11" in doc["SupportedProductTypes"],
          "product or version mismatch")
    selected = pid1.identity(doc)
    expected = {"KernelCache": KERNEL, "RestoreKernelCache": KERNEL,
                "RestoreRamDisk": RAMDISK, "RestoreTrustCache": COMPANION}
    result = {}
    for name in pid1.ROLES:
        entry = selected[name]
        info = entry["Info"]
        tag = info.get("Img4PayloadType")
        check(info["Path"] == expected[name] and isinstance(entry["Digest"], bytes),
              "component path or digest type")
        check(entry["Trusted"] is True and info["Personalize"] is True, "missing manifest declarations")
        check(tag == (TYPES[name] if name in ("RestoreKernelCache", "RestoreTrustCache") else None),
              "manifest payload type")
        check(info["IsLoadedByiBoot"] is (name == "RestoreTrustCache"), "iBoot declaration")
        result[name] = dict(path=info["Path"], digest=entry["Digest"].hex(), declared_payload_type=tag,
                            personalize=info["Personalize"], trusted=entry["Trusted"],
                            loaded_by_iboot=info["IsLoadedByiBoot"])
    return result


def header_hint(first, size):
    """Identify just the outer ASCII markers. This is not DER validation."""
    if len(first) < 8 or first[0] != 0x30:
        return None
    count = first[1] & 0x7f if first[1] >= 0x80 else 0
    if count > 4 or first[1] == 0x80:
        return None
    pos = 2 + count
    length = int.from_bytes(first[2:pos], "big") if count else first[1]
    if pos + length != size or first[pos:pos+2] != b"\x16\x04":
        return None
    marker = first[pos+2:pos+6]
    if marker not in (b"IM4P", b"IM4M", b"IMG4"):
        return None
    kind = None
    if marker == b"IM4P" and first[pos+6:pos+8] == b"\x16\x04":
        kind = first[pos+8:pos+12].decode("ascii", "replace")
    return {"marker": marker.decode("ascii"), "type": kind}


@contextmanager
def regular(path, maximum):
    handle = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        st = os.fstat(handle)
        check(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= maximum, "regular file and size required")
        with open(f"/proc/self/fd/{handle}", "rb") as fp:
            check(os.path.samestat(st, os.fstat(fp.fileno())), "input identity drift")
            yield fp, st.st_size
            end = os.fstat(fp.fileno())
            check((st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
                  (end.st_size, end.st_mtime_ns, end.st_ctime_ns), "input changed during read")
    finally:
        os.close(handle)


def sample(stream, size, spec):
    sha384, sha256 = hashlib.sha384(), hashlib.sha256()
    n = crc = 0
    hint = None
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        if not n:
            hint = header_hint(chunk[:24], size)
        n += len(chunk)
        check(n <= size, "overlong component")
        crc = binascii.crc32(chunk, crc)
        sha384.update(chunk)
        sha256.update(chunk)
    check(n == size, "truncated component")
    matches = [name for name, role in spec.items() if role["digest"] == sha384.hexdigest()]
    check(len(matches) <= 1, "ambiguous component digest")
    return dict(size=size, crc32=crc, header_hint=hint, sha256=sha256.hexdigest(), sha384=sha384.hexdigest(),
                digest_roles=matches, matching_originals=[
                    k for k in matches if hint == {"marker": "IM4P", "type": TYPES[k]}])


def zip_inventory(z, spec):
    """Read only bounded members from a local ZIP. The whole IPSW is not authenticated."""
    seen = Counter(e.filename for e in z.infolist())
    names = {entry["path"] for entry in spec.values()}
    check(all(seen[n] == 1 for n in names | {"BuildManifest.plist"}), "missing or duplicate IPSW member")

    def member(name, cap):
        info = z.getinfo(name)
        mode = info.external_attr >> 16
        check(not info.is_dir() and not info.flag_bits & 1 and
              stat.S_IFMT(mode) in (0, stat.S_IFREG) and 0 < info.file_size <= cap and
              info.orig_filename == name, "unexpected ZIP member")
        return info

    manifest = member("BuildManifest.plist", 48 << 20)
    check(hashlib.sha256(z.read(manifest)).hexdigest() == pid1.MANIFEST, "IPSW manifest mismatch")
    details = {}
    for name in sorted(names):
        related = [k for k in spec if spec[k]["path"] == name]
        info = member(name, max(LIMITS[k] for k in related))
        with z.open(info) as stream:
            row = sample(stream, info.file_size, spec)
        check(set(row["digest_roles"]) <= set(related), "IPSW role/path conflict")
        check(row["crc32"] == info.CRC, "ZIP member CRC mismatch")
        details[name] = dict(row, member_roles=related, packed=info.compress_size,
                             local_header_offset=info.header_offset)
    return details


def receipt_check(record, manifest, extracted, spec, index):
    """Cross-check a pinned Range request receipt, not a complete local ZIP."""
    check(record["identity"] == index and record["manifest_sha256"] == pid1.MANIFEST and
          record["component"] == "RestoreTrustCache" and record["matches"] is True, "receipt identity")
    check(record["sha256"] == COMPANION_SHA == extracted["RestoreTrustCache"]["sha256"] and
          record["sha384"] == record["expected_sha384"] == spec["RestoreTrustCache"]["digest"],
          "receipt TrustCache identity")
    checks = {"BuildManifest.plist": (len(manifest), binascii.crc32(manifest))}
    for role in ("KernelCache", "RestoreRamDisk", "RestoreTrustCache"):
        item = extracted[role]
        check(item["matching_originals"] == [role], "receipt original mismatched")
        checks[spec[role]["path"]] = (item["size"], item["crc32"])
    check(record["size"] == 27206093542 and set(record["items"]) == set(checks), "receipt archive")
    bounds = []
    for name, item in record["items"].items():
        check(item["path"] == name and (item["file"], item["crc"]) == checks[name],
              "receipt size or CRC")
        start, length = item["offset"], item["compressed"]
        check(type(start) is int and type(length) is int and 0 < start < start + length < record["size"],
              "receipt range")
        bounds.append((start, start + length))
    bounds.sort()
    check(all(x[1] <= y[0] for x, y in zip(bounds, bounds[1:])), "overlapping receipt ranges")
    return dict(source="pinned local range receipt", zip_size=record["size"], url=record["url"],
                local_length_and_crc_match=sorted(checks), manifest_identity_index=index,
                remote_requeried=False, receipt_sha256=RECEIPT_SHA)


def inventory(stock, ramdisk=None, companion=None, restore_kernel=None, ipsw=None, receipt=None):
    raw = pid1.inputs.regular(stock / "BuildManifest.plist", 48 << 20)
    check(hashlib.sha256(raw).hexdigest() == pid1.MANIFEST, "manifest SHA-256")
    doc = plistlib.loads(raw)
    spec = roles(doc)
    if receipt and companion is None:
        companion = receipt.parent / Path(COMPANION).name
    candidates = {"KernelCache": stock / "kernel.im4p",
                  "RestoreRamDisk": ramdisk if ramdisk else stock / RAMDISK,
                  "RestoreTrustCache": companion if companion else stock / COMPANION,
                  "RestoreKernelCache": restore_kernel}
    extracted = {}
    for name, path in candidates.items():
        if path is None:
            continue
        try:
            with regular(path, LIMITS[name]) as (stream, size):
                extracted[name] = sample(stream, size, spec)
        except FileNotFoundError:
            if path in (ramdisk, companion, restore_kernel):
                raise
    receipt_summary = None
    if receipt:
        record = pid1.inputs.regular(receipt, 1 << 20)
        check(hashlib.sha256(record).hexdigest() == RECEIPT_SHA, "unrecognized archive receipt")
        selected = pid1.identity(doc)
        index, = [i for i, row in enumerate(doc["BuildIdentities"]) if row["Manifest"] is selected]
        check(all(k in extracted for k in ("RestoreRamDisk", "KernelCache", "RestoreTrustCache")),
              "receipt needs the stock kernel, original ramdisk and companion")
        receipt_summary = receipt_check(json.loads(record), raw, extracted, spec, index)
    members = {}
    if ipsw is not None:
        with regular(ipsw, 64 << 30) as (stream, _), zipfile.ZipFile(stream) as archive:
            members = zip_inventory(archive, spec)
    available = {k for item in (*extracted.values(), *members.values()) for k in item["matching_originals"]}
    return dict(build=doc["ProductBuildVersion"], manifest_sha256=pid1.MANIFEST,
                identity="Mac17,11 / k114cap / 0x6050 / 4 / Customer Erase Install (IPSW)",
                roles=spec, extracted_inputs=extracted, range_receipt=receipt_summary, local_zip_members=members,
                local_zip_members_checked=ipsw is not None, matching_originals=sorted(available),
                unconfirmed_roles=sorted(spec.keys() - available), whole_ipsw_verified=False,
                im4m_verified=False, personalization_verified=False, trust_cache_loaded="not assessed",
                code_directory_membership={"/sbin/launchd": "not assessed", "/usr/lib/dyld": "not assessed"},
                execution_authorized_by_inventory=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=pid1.inputs.APPLE)
    for option in ("ramdisk", "companion", "restore-kernel", "ipsw", "receipt"):
        parser.add_argument("--" + option, type=Path)
    try:
        print(json.dumps(inventory(**vars(parser.parse_args())), indent=2))
    except (ValueError, OSError, KeyError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
