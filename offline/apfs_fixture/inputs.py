"""Check the locked CI blank volume and a plain, unmodified Apple recovery component.

Only regular files are accepted. No host volumes, kernel extensions, system
installation, target disks, encrypted images or changes to boot policies.
"""
import argparse
import ctypes
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import sys
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from offline.apfs_fixture import packages, preflight

LAB = packages.WORK
APPLE = LAB / "stock/ipsw/26C5035r"
SIZES = {"macos":128 << 20, "restore":368 << 20}
VOLUMES = {
    "macos": ("58e6771d5fd8d149e236ff7c4c4ee04f764501cd93963a4eadfbd18bb4c053c2", "ArmVirtBlank", "1527cd4e-360f-4edd-8320-6deef7728555"),
    "restore": ("bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7", "ramdisk", "0523ef47-5136-4374-9186-0a14fcbb735f"),
}
CI_ZIP = "8a518d4bde61bbff1c5968966f421af795cd6c0d224496186c294441d09e79b4"
RUN = "52082264975"
REV = "1e7d29ec661a182b6f77459ab49b05d83b0d095f"
COMPONENT = "c1a9ff0be65d2ed6f272ee5a285b97be0a6d5413906a997a6a784fab29f8b897"
check = packages.check


def regular(path, limit):
    anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        st = os.fstat(anchor)
        check(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, "regular input required")
        with open(f"/proc/self/fd/{anchor}","rb") as f:
            check(os.path.samestat(st,os.fstat(f.fileno())), "input identity")
            data = f.read(limit+1)
        check(len(data)==st.st_size, "input size changed")
        return data
    finally:
        os.close(anchor)


def control(path):
    import io
    data = regular(path,4<<20)
    check(hashlib.sha256(data).hexdigest()==CI_ZIP, "CI archive changed")
    with ZipFile(io.BytesIO(data)) as archive:
        check(len(archive.infolist())==2 and archive.getinfo("blank.cdr").file_size==SIZES["macos"]
              and archive.getinfo("fixture.json").file_size <= 4096, "CI package")
        r = json.loads(archive.read("fixture.json"))
        check((r["run_id"],r["revision"],r["macos_build"],r["sha256"],r["bytes"]) ==
              (RUN,REV,"25G342",VOLUMES["macos"][0],SIZES["macos"]), "CI runner provenance")
        return archive.read("blank.cdr")


def recovery(path):
    """Accept this complete DER sequence with exactly one plain octet string."""
    data = regular(path,SIZES["restore"]+27)
    check(hashlib.sha256(data).hexdigest()==COMPONENT and
          data[:27]==bytes.fromhex("3084170000151604494d345016047264736b160130048417000000"),
          "expected exact, plain RestoreRamDisk IM4P")
    manifest = plistlib.loads(regular(APPLE/"BuildManifest.plist",48<<20))
    check(manifest["ProductBuildVersion"]=="26C5035r", "wrong OS build")
    matched = [r for r in manifest["BuildIdentities"] if r["Info"]["DeviceClass"]=="k114cap"
               and r["Info"]["Variant"]=="Customer Erase Install (IPSW)" and
               int(r["ApChipID"],16)==0x6050 and int(r["ApBoardID"],16)==4 and
               r["Info"]["RestoreBehavior"]=="Erase" and
               r["Manifest"]["RestoreRamDisk"]["Info"]["Path"]=="141-22079-021.dmg"]
    check(len(matched)==1 and all(hashlib.sha384(data).digest()==r["Manifest"]["RestoreRamDisk"]["Digest"]
                          for r in matched), "RestoreRamDisk manifest mismatch")
    return data[27:]


def inspect(path, origin):
    raw = (control if origin=="macos" else recovery)(path)
    expected, label, volume_id = VOLUMES[origin]
    check(len(raw)==SIZES[origin] and hashlib.sha256(raw).hexdigest()==expected, "raw image digest")
    disk=preflight.inspect_container(raw)
    check(disk["sequential"] and not disk["first_mismatch"], "checkpoint geometry")
    return raw, dict(origin=origin, sha256=expected, size=len(raw), label=label, volume_uuid=volume_id,
                     checkpoint=disk, host_mounted=False, user_space_proven=False)


@contextmanager
def opened_root(fd, tools, metadata):
    lib = tools/"lib"
    for name in ("libbfio","libfsapfs"):
        ctypes.CDLL(str(lib/"x86_64-linux-gnu"/(name+".so.1.0.0")),mode=ctypes.RTLD_GLOBAL)
    so, = (lib/"python3/dist-packages").glob("pyfsapfs.cpython-312-*.so")
    spec = importlib.util.spec_from_file_location("pyfsapfs",so)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    store = reader.open(f"/proc/self/fd/{fd}",mode="r")
    check(not store.is_locked() and store.size==metadata["size"] and store.number_of_volumes==1,
          "unsupported volume count or locked container")
    vol = store.volumes[0]
    check(not vol.is_locked() and vol.identifier==metadata["volume_uuid"] and vol.name==metadata["label"],
          "unexpected or locked volume")
    root = vol.root_directory
    check(root.identifier==2,"unexpected root inode")
    try:
        yield root, reader.get_version()
    finally:
        del root,vol
        store.close()


def listing(fd, tools, metadata):
    with opened_root(fd, tools, metadata) as (root, version):
        entries = {e.name:e for e in root.sub_file_entries}
        result = dict(locked=False,root_inode=root.identifier,root_count=len(entries),
                      dev_directory="dev" in entries, launchd=False, reader_version=version)
        if metadata["origin"]=="macos":
            check(not entries, "CI sample not empty")
        elif "sbin" in entries:
            result["launchd"] = any(e.name=="launchd" for e in entries["sbin"].sub_file_entries)
        del entries,root
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("origin",choices=tuple(VOLUMES))
    cli.add_argument("input",type=Path)
    args = cli.parse_args()
    raw, meta = inspect(args.input,args.origin)
    os.umask(0o077)
    out = LAB/("volume-"+meta["sha256"][:16])
    out.mkdir(mode=0o700,exist_ok=True)
    st = out.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077, "private folder")
    path=out/"volume.apfs"
    if not path.exists():
        with path.open("xb") as f:
            f.write(raw)
            os.fchmod(f.fileno(),0o400)
    st=path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and
          stat.S_IMODE(st.st_mode)==0o400 and st.st_size==len(raw), "volume file")
    with tempfile.TemporaryDirectory(dir=out) as t, path.open("rb") as f:
        check(os.path.samestat(os.fstat(f.fileno()),st) and hashlib.file_digest(f,"sha256").hexdigest()
              ==meta["sha256"],"stored file drift")
        meta["directory"] = listing(f.fileno(),packages.unpack(Path(t),True),meta)
    print(json.dumps(meta,indent=2))


if __name__=="__main__":
    main()
