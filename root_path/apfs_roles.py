"""Join five frozen plaintext APFS fixtures to existing mount observations. No mounting."""
import argparse
from collections import defaultdict
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import mmap
import os
from pathlib import Path
import stat
from struct import unpack_from as read
from uuid import UUID

from . import app_seal, app_streams, volume
from .volume import check, inputs, inventory, preflight

B = preflight.BS
BOOT = "d46f663a47b47dc8476f223125b819ce8af6527da7c3679ee71f3b94b31e0f4b"
CATALOG = "c4973fccd94b4be4f92b7c4379e07fd467ad296df6b683d314e4222f40acb4dc"
CASY = "4062a8eab4e71f373a1977c9ed6b04d75a153f895f19b6abd1c6f27cacd1180f"
LABELS = dict(macos="ArmVirtBlank", resolute="ArmVirtBlank", noble="ArmVirtBlank",
              restore="ramdisk", app="AppCryptex")


def pinned(path, digest, limit=128 << 10):
    data = inputs.regular(path, limit)
    check(sha256(data).hexdigest() == digest, "receipt drift " + path.name)
    return data


def space(block, nx, sm):
    """One main device, one CIB, direct bitmaps. Report gross container counters only."""
    xid, = read("<Q", nx, 16)
    count, = read("<Q", nx, 40)
    oid, = read("<Q", nx, 152)
    check(preflight.header(sm) == (oid, xid, 0x80000005, 0), "space manager identity")
    bs, per_chunk, per_cib, per_cab = read("<4I", sm, 32)
    blocks, n, cibs, cabs, free, offset = read("<QQIIQI", sm, 48)
    check((blocks, bs, per_chunk, per_cib, per_cab, cibs, cabs) ==
          (count, B, B*8, 126, 507, 1, 0) and 0 < n <= per_cib and
          n == (blocks + per_chunk - 1)//per_chunk and 384 <= offset <= B-8 and offset % 8 == 0 and
          not any(sm[96:128]) and not any(sm[184:200]), "space manager layout or reserves")
    addr, = read("<Q", sm, offset)
    cib = block(addr)
    check(preflight.header(cib) == (addr, xid, 0x40000007, 0) and
          read("<II", cib, 32) == (0, n), "chunk index")
    seen, chunks = {addr}, []
    for i in range(n):
        tx, start, length, available, bitmap = read("<QQIIQ", cib, 40+32*i)
        check(0 < tx <= xid and start == per_chunk*i and length == min(per_chunk, blocks-start)
              and bitmap and bitmap not in seen, "chunk extent")
        seen.add(bitmap)
        bits = int.from_bytes(block(bitmap), "little")
        check(bits.bit_length() <= length and bits.bit_count() + available == length, "bitmap accounting")
        chunks.append(available)
    check(sum(chunks) == free <= count, "chunk and container free counts")
    return dict(chunk_free_blocks=chunks, free_blocks=free, free_bytes=free*B,
                allocated_blocks=count-free, guest_writable_bytes=None)


def superblock(block, nx):
    """Resolve the one active APSB through the container's single-leaf object map."""
    xid, = read("<Q", nx, 16)
    oid, = read("<Q", nx, 160)
    slots, fs = read("<IQ", nx, 180)
    check(slots == 1 and fs and not any(nx[192:984]), "expected one volume")
    omap = block(oid)
    flags, snapshots, kind, _, root = read("<4IQ", omap, 32)
    check(preflight.header(omap) == (oid, xid, 0x4000000b, 0)
          and (flags, snapshots, kind) == (1, 0, 0x40000002), "container OMAP")
    leaf = block(root)
    tree_flags, *detail = read("<6IQQ", leaf, B-40)
    check(preflight.header(leaf) == (root, xid, kind, 11) and tree_flags in (16, 18) and
          detail == [B, 16, 16, 16, 16, 1, 1], "single mapping leaf")
    (key, val), = app_seal.pairs(leaf, 7, 0)
    flags, size, addr = read("<IIQ", val)
    check(read("<QQ", key) == (fs, xid) and (flags, size) == (0, B), "volume mapping")
    sb = block(addr)
    check(preflight.header(sb) == (fs, xid, 13, 0) and read("<4sI", sb, 32) == (b"APSB", 0),
          "volume identity")
    return sb


def volume_fields(sb):
    features, readonly, incompatible = read("<3Q", sb, 40)
    reserve, quota, allocated = read("<3Q", sb, 72)
    files, dirs, links, others, snapshots = read("<5Q", sb, 184)
    flags, = read("<Q", sb, 264)
    role, reserved, root_xid, rolling = read("<HHQQ", sb, 964)
    seal, fext = read("<QQ", sb, 1024)
    # Only the exact observed plaintext flag set is supported. Do not interpret crypto metadata.
    check(flags == 1 and rolling == 0, "unsupported encryption state")
    check(not readonly and features == 2 and incompatible in (1, 8, 33), "unsupported volume features")
    sealed = bool(incompatible & 0x20)
    check(bool(seal) == bool(fext) == sealed, "seal tree consistency")
    check(role == reserved == snapshots == root_xid == 0 and not any(sb[1008:1024])
          and not any(sb[160:176]) and not any(sb[1000:1008]), "unexpected role, group or snapshot")
    check(reserve == quota == 0 and allocated, "volume accounting")
    return dict(name=sb[704:960].split(b"\0", 1)[0].decode("ascii"),
                uuid=str(UUID(bytes=sb[240:256])), role=role, volume_group=None,
                snapshots=snapshots, root_to_xid=root_xid, sealed_feature=sealed,
                fs_flags=flags, unencrypted=True, features=features,
                readonly_compatible_features=readonly, incompatible_features=incompatible,
                allocated_blocks=allocated, reserved_blocks=reserve, quota_blocks=quota,
                files=files, directories=dirs, symlinks=links, other_objects=others)


def app_index(data, media):
    """Use only signed catalog keys, directory records and inodes. No stream decoding."""
    from .media import root_measurement
    casy = pinned(media/"Cryptex1,AppVolume", CASY, 229)
    rows, _, block = app_seal.catalog(data, root_measurement(casy, "casy"))
    mapping, inodes = defaultdict(list), {}
    for key, value in rows:
        id_type, = read("<Q", key)
        oid, kind = id_type & ((1 << 60)-1), id_type >> 60
        if kind == 3:
            inodes[oid] = value
        if kind == 9:
            mapping[oid].append((key[12:-1].decode(), read("<Q", value)[0]))
    paths = app_streams.paths(mapping, inodes)
    check(not ({volume.INIT, volume.LOADER, volume.VERSION} & paths.keys()), "App root controls")
    # These two addresses and the five ephemeral records are pinned by app_seal.checkpoint.
    return block(11888), block(11774), dict(casy_catalog_verified=True, system_version_present=False,
                                           launchd_present=False, dyld_present=False)


def identify(kind, path, digest, media):
    expected = app_seal.SIZE if kind == "app" else inputs.SIZES["restore" if kind == "restore" else "macos"]
    with inventory.regular(path, expected) as (stream, size), mmap.mmap(
            stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        mode = stat.S_IMODE(os.fstat(stream.fileno()).st_mode)
        check(size == expected and sha256(view).hexdigest() == digest,
              "expected frozen plaintext fixture")

        def block(addr):
            check(0 < addr < size//B, "container block bounds")
            return view[addr*B:(addr+1)*B]

        if kind == "app":
            nx, sm, extra = app_index(view[:], media)
            sequential = True
        else:
            status = preflight.inspect_container(view)
            nx = block(int(status["nxsb_block"], 16))
            entry, = [e for e in status["entries"] if e["role"] == "SPACEMAN"]
            check(entry["size"] == B, "single space manager block")
            sm = block(int(entry["paddr"], 16))
            sequential = status["sequential"]
            check(sequential == (kind != "noble"), "checkpoint-order control")
            extra = {}
        sb = volume_fields(superblock(block, nx))
        accounting = space(block, nx, sm)
        check(sb["name"] == LABELS[kind] and sb["sealed_feature"] == (kind == "app")
              and sb["allocated_blocks"] <= accounting["allocated_blocks"], "volume classification")
        if kind == "restore":
            prior = json.loads(pinned(media/"boot-files.json", BOOT))
            source, version = prior["source"], prior["boot_files"]["version"]
            check(source["sha256"] == digest and source["volume_uuid"] == sb["uuid"]
                  and version["declares_restore"] and version["product_build_matches"], "version receipt")
            extra = dict(system_version_present=True, product_version="27.3",
                         build=prior["target_build"], release_type="Restore", version_receipt_sha256=BOOT)
        elif kind != "app":
            check(all(sb[k] == 0 for k in ("files", "directories", "symlinks", "other_objects")),
                  "blank volume counts")
            extra["system_version_present"] = False
        return dict(sha256=digest, mode=oct(mode), host_mapping_read_only=memoryview(view).readonly,
                    container_uuid=str(UUID(bytes=nx[72:88])), block_size=B, block_count=size//B,
                    checkpoint_xid=read("<Q", nx, 16)[0], checkpoint_sequential=sequential,
                    volume=sb, space=accounting, preboot_volume_present=False, **extra)


def mount_bindings(item, text, rc):
    """Cross-check the APFS log beyond the existing ordered mount return assertions."""
    sb = item["volume"]
    if not item["checkpoint_sequential"]:
        check(rc == 19 and "md0s1 mount-complete" not in text and
              "md0 unexpected checkpoint map entry address" in text, "negative mount control")
        return dict(mount_complete=False, named_snapshot_lookup=None,
                    explicit_volume_ro_message=False)
    check(rc == 0, "mount return")
    features = ".".join(format(sb[name], "x") for name in
                        ("incompatible_features", "readonly_compatible_features", "features"))
    identity = (f"md0s1 vol-uuid: {sb['uuid'].upper()} block size: {item['block_size']} "
                f"block count: {item['block_count']} (unencrypted; flags: {hex(sb['fs_flags'])}; "
                f"features: {features})")
    markers = [f"best xid {item['checkpoint_xid']} @",
               "md0s1 failed to get root-snapshot-name from DT",
               "md0s1 failed to retrieve default root snapshot xid: No such file or directory (2)",
               "md0s1 failed to find named root snapshot: Need authenticator (81)",
               identity, f"Volume {sb['name']} role {hex(sb['role'])} is not a System or Data volume",
               "md0s1 mount-complete volume " + sb["name"]]
    pos = 0
    for marker in markers:
        check(text.count(marker) == 1 and text.find(marker, pos) >= 0, "mount detail " + marker)
        pos = text.index(marker, pos) + len(marker)
    return dict(mount_complete=True, named_snapshot_lookup=dict(dt_name_missing=True, default_error=2,
                                                              named_error=81, verified_snapshot=False),
                explicit_volume_ro_message="but volume is RO" in text)


def observation(captures, record, item):
    from platform_lab import ram
    folder, pin = record[:2]
    root = captures/folder
    report = json.loads(pinned(root/"result.json", pin, 1 << 20))
    check(report["ram_fixture"]["sha256"] == item["sha256"], "RAM to media binding")
    msg = "md_mount_ret-msgbuf.bin"
    text = pinned(root/msg, report["files"][msg]).decode("utf-8", "replace")
    follow = report["root_follow"]
    stages = follow["stages"]
    with redirect_stdout(StringIO()):
        ram.verify_mount(report, stages[stages.index("_timer_intr")+1:stages.index("md_mount_ret")+1], text)
    md = follow["samples"]["md_mount_ret"]["md"]
    detail = mount_bindings(item, text, md["w0"])
    return dict(report_sha256=pin, timebase=report["timebase"], root_mount_rc=md["w0"],
                md_device_read_only=md["mdev"][0]["read_only"], sampled_final_vfs_read_only=None,
                **detail)


def installed_layout(items):
    """Describe evidence for a conventional installed volume group, without inferring bootability."""
    def groups(role):
        return {(i["container_uuid"], i["volume"]["volume_group"]) for i in items.values()
                if i["volume"]["role"] == role and i["volume"]["volume_group"]}
    pairs = groups(1) & groups(0x40)
    preboot = {i["container_uuid"] for i in items.values() if i["volume"]["role"] == 0x10}
    return dict(paired_system_data_groups=len(pairs),
                groups_with_preboot=sum(container in preboot for container, _ in pairs),
                system_snapshot_count=sum(i["volume"]["snapshots"] for i in items.values()
                                          if i["volume"]["role"] == 1),
                unverified=["Preboot files for selected system", "matching boot collection",
                            "authenticated root snapshot", "installed system version",
                            "System volume seal", "SystemOS cryptex", "effective guest mount flags"])


def review(media, captures):
    from offline.root_contract import __main__ as contract
    from platform_lab import ram
    from platform_lab.test_recovery_runtime import ORIGINALS
    from platform_lab.test_root_runtime import CAPTURES

    contract.sources()
    table = {kind: [record] for kind, record in CAPTURES.items()}
    table["restore"] = [ORIGINALS[k] for k in ("mount", "native19", "scaled24")]
    sources = dict(ram.SOURCES, app=(app_seal.DIGEST, media/app_seal.APP))
    items = {}
    for kind, (pin, path) in sources.items():
        item = items[kind] = identify(kind, path, pin, media)
        item["armvirt"] = [observation(captures, record, item) for record in table.get(kind, [])]
    check(len({record["container_uuid"] for record in items.values()}) == len(items) and
          len({record["volume"]["uuid"] for record in items.values()}) == len(items), "volume aliases")
    catalog = json.loads(pinned(media/"canonical.json", CATALOG))
    dirs = ["/System/Volumes/" + name for name in ("Preboot", "Data", "Update")]
    check(all(catalog["paths"][p]["kind"] == "dir" for p in dirs), "customer mount point evidence")
    return dict(fixtures=items, initial_xnu_vfs_flags="MNT_RDONLY | MNT_ROOTFS",
                customer_catalog_directories=dirs, customer_catalog_receipt=CATALOG,
                installed_system_evidence=installed_layout(items),
                guest_started=False, mounted_by_audit=False, boot_authorized=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--captures", type=Path, default=Path(__file__).resolve().parents[1]/"chain")
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
