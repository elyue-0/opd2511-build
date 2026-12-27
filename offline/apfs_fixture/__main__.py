"""Make one *new* read-only empty 128 MiB APFS sample in a private WSL directory.
python3 -B offline/apfs_fixture --self-test
Repeat with --offline after the signed DEB cache has been populated. No input
image, output path, mount, device or virtual machine is accepted. This tests
Linux formatter and reader interoperability, not Apple compatibility or boot.
"""
import argparse
import ctypes
import importlib.util
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import uuid

from packages import check, unpack, WORK, SIGNER, INDEX_SHA, PACKAGES, sha256

PAGE = 4096
BLOCKS = 32768
LABEL = "ArmVirtBlank"


def create(path, blocks, tools, *, negative=False):
    """Only the inherited descriptor names the new regular file for mkapfs."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
              and not st.st_size and 0 < blocks <= BLOCKS, "new regular file required")
        os.ftruncate(fd, blocks*PAGE)
        container, volume = uuid.uuid4(), uuid.uuid4()
        result = subprocess.run([tools/"sbin/mkapfs", "-L", LABEL, "-U", str(container),
            "-u", str(volume), f"/proc/self/fd/{fd}", str(blocks)], pass_fds=(fd,),
            capture_output=True, timeout=30)
        if negative:
            check(result.returncode == 1 and b"small containers are not supported" in result.stderr,
                  "unexpected minimum size result")
            return
        check(result.returncode == 0 and not result.stdout and not result.stderr, "mkapfs failed")
        check(os.fstat(fd).st_size == blocks*PAGE, "formatter changed size")
        os.fsync(fd)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)
    return st, container, volume


def checksum(block):
    # APFS object Fletcher-64, same arithmetic as UniXNU make-macos-data-seed.py.
    mod = 0xffffffff
    a = b = 0
    for word, in struct.iter_unpack("<I", block[8:]):
        a = (a + word) % mod
        b = (a + b) % mod
    lo = mod - (a + b) % mod
    return struct.pack("<II", lo, mod - (a + lo) % mod)


def header_scan(data, c, v):
    # Public packed offsets, linux-apfs-rw 0.3.2-0ubuntu5 apfs_raw.h,
    # apfs_nx_superblock and apfs_superblock. Only this formatter's blank layout.
    containers, volumes = [], []
    for at in range(0, len(data), PAGE):
        magic = data[at+32:at+36]
        if magic not in (b"NXSB", b"APSB"):
            continue
        block = data[at:at+PAGE]
        check(block[:8] == checksum(block), "superblock checksum")
        if magic == b"NXSB":
            check(struct.unpack_from("<IQ", block, 36) == (PAGE, BLOCKS) and
                  block[72:88] == c.bytes, "container geometry")
            ids = struct.unpack_from("<100Q", block, 184)
            check(ids[0] and not any(ids[1:]), "single volume")
            containers.append(at//PAGE)
        else:
            check(block[240:256] == v.bytes and block[704:960].split(b"\0")[0] == LABEL.encode(),
                  "volume identity")
            check(struct.unpack_from("<Q", block, 264)[0] == 1, "expected only APFS_FS_UNENCRYPTED")
            check(not any(struct.unpack_from("<5Q", block, 184)) and
                  struct.unpack_from("<H", block, 964)[0] == 0, "empty regular volume required")
            volumes.append(at//PAGE)
    check(containers[:1] == [0] and len(containers) >= 2 and len(volumes) == 1, "superblock coverage")
    return dict(nxsb_blocks=containers, apsb_blocks=volumes, volume_flags=1, unencrypted=True, role=0)


def independent(tools, fd, c, v):
    # Load only the freshly extracted distribution libraries. No installation.
    lib = tools / "lib"
    for name in ("libbfio", "libfsapfs"):
        ctypes.CDLL(str(lib/"x86_64-linux-gnu"/(name+".so.1.0.0")), mode=ctypes.RTLD_GLOBAL)
    so, = (lib/"python3/dist-packages").glob("pyfsapfs.cpython-312-*.so")
    spec = importlib.util.spec_from_file_location("pyfsapfs", so)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    # Use the read-only path API. This version's Python file-object wrapper
    # can crash during teardown. Never supply credentials or try to unlock.
    store = reader.open(f"/proc/self/fd/{fd}", mode="r")
    check(not store.is_locked() and store.size == BLOCKS*PAGE and
          store.identifier == str(c) and store.number_of_volumes == 1, "independent container")
    volume = store.volumes[0]
    check(not volume.is_locked() and volume.identifier == str(v) and volume.name == LABEL, "independent volume")
    root = volume.root_directory
    check(root.identifier == 2 and root.number_of_sub_file_entries == 0 and
          list(root.sub_file_entries) == [], "independent root directory")
    del root, volume
    store.close()
    return dict(reader="libfsapfs "+reader.get_version(), root_inode=2, entries=[], locked=False)


def validate(path, tools, st, c, v):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        check(os.path.samestat(st, info) and info.st_nlink == 1 and
              stat.S_IMODE(info.st_mode) == 0o400 and info.st_size == BLOCKS*PAGE, "file identity")
        with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
            digest = sha256(data).hexdigest()
            fields = header_scan(data, c, v)
            result = subprocess.run([tools/"sbin/apfsck", "-cuw", f"/proc/self/fd/{fd}"],
                                    pass_fds=(fd,), capture_output=True, timeout=45)
            check(result.returncode == 0 and not result.stdout and not result.stderr, "apfsck diagnostics")
            listing = independent(tools, fd, c, v)
            check(sha256(data).hexdigest() == digest and os.fstat(fd).st_mtime_ns == info.st_mtime_ns,
                  "file changed during verification")
        return dict(sha256=digest, bytes=info.st_size, block_size=PAGE, container_uuid=str(c),
                    volume_uuid=str(v), label=LABEL, mode="0400", apfsck_cuw=0, **fields, **listing)
    finally:
        os.close(fd)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--offline", action="store_true", help="Use only the previously verified DEB cache")
    cli.add_argument("--self-test", action="store_true", help="Try smaller, independent disposable regular files")
    opt = cli.parse_args()
    os.umask(0o077)
    check(sys.version_info[:2] == (3, 12) and os.getuid() != 0 and WORK == WORK.resolve()
          and WORK.is_dir() and WORK.stat().st_uid == os.getuid(), "expected unprivileged Ubuntu Noble WSL")
    os.environ["LC_ALL"] = "C"
    with tempfile.TemporaryDirectory(dir=WORK, prefix="apfs-build-") as tmp:
        base = Path(tmp)
        os.environ["TMPDIR"] = tmp
        tools = unpack(base, opt.offline)
        sizes = []
        if opt.self_test:
            sizes = [m*256 for m in (32, 64, 72, 80, 96, 104, 112, 116, 120, 127)] + [BLOCKS-1]
            for blocks in sizes:
                create(base/f"small-{blocks}.apfs", blocks, tools, negative=True)
        path = base / "empty.apfs"
        data = validate(path, tools, *create(path, BLOCKS, tools))
        data.update(scope="new empty ordinary file, no mount or guest", archive_signature=SIGNER,
                    packages_index=INDEX_SHA, packages={k: dict(version=v, sha256=h)
                     for k,(v,h) in PACKAGES.items()}, rejected_block_counts=sizes,
                    apple_compatibility_verified=False, boot_demonstrated=False)
        out = Path(tempfile.mkdtemp(dir=WORK, prefix="apfs-empty-"))
        with (out/"fixture.json").open("x", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        # A hard link fails if the destination exists. Remove only our own
        # temporary name, leaving one read-only ordinary file.
        os.link(path, out/path.name, follow_symlinks=False)
        path.unlink()
    print(json.dumps({"output": str(out), **data}, indent=2))


if __name__ == "__main__":
    main()
