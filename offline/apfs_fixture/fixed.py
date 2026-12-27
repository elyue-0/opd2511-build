"""New blank 128 MiB APFS control with Ubuntu Resolute's unmodified apfsprogs.

Run python3 -B offline/apfs_fixture/fixed.py. Requires the local Noble reader
cache from the original fixture. --download permits fetching *only* the pinned
Resolute archive metadata and package if missing. No input media or device.
"""
import argparse
from hashlib import sha256
import importlib.util
import json
import lzma
import mmap
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from urllib.request import urlopen

from preflight import inspect_container
from packages import WORK, PACKAGES, SIGNER, INDEX_SHA, check, trusted_index

SPEC = importlib.util.spec_from_file_location("original_fixture", Path(__file__).with_name("__main__.py"))
original = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(original)
CACHE = WORK / "apfs-apt-resolute-20260423"
RELEASE = "dists/resolute/InRelease"
INDEX = "dists/resolute/universe/binary-amd64/Packages.xz"
DEB = "pool/universe/a/apfsprogs/apfsprogs_0.2.1-4_amd64.deb"
PINS = {
    RELEASE: (135549, "45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c"),
    INDEX: (15960824, "1587be86d66d38542325215e0e109f75bd695c8f24d793ace2762038a6ad581e"),
    DEB: (93912, "efd811bd8b33d9e647e2f46afe9b052066c9cbe6cb1a8faabc0597642340f6b8"),
}


def private(path):
    st = path.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077, "cache directory")


def read_pin(path, size, digest):
    st = path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and st.st_size == size,
          "regular package input: " + path.name)
    raw = path.read_bytes()
    check(sha256(raw).hexdigest() == digest, "package digest: " + path.name)
    return raw


def resolve(base, download):
    if not CACHE.exists():
        check(download, "missing Resolute cache; use --download to populate")
        tmp = base / "archive"
        tmp.mkdir(mode=0o700)
        for name, (size, digest) in PINS.items():
            url = "https://archive.ubuntu.com/ubuntu/" + name
            with urlopen(url, timeout=100) as response:
                check(response.url == url and response.status == 200, "unexpected archive location")
                raw = response.read(size + 1)
            check(len(raw) == size and sha256(raw).hexdigest() == digest, "download identity")
            with (tmp / Path(name).name).open("xb") as out:
                out.write(raw)
        check(not CACHE.exists(), "concurrent package creation")
        tmp.rename(CACHE)
    private(CACHE)
    files = {name: CACHE / Path(name).name for name in PINS}
    release = read_pin(files[RELEASE], *PINS[RELEASE]).decode()
    status = subprocess.check_output(["/usr/bin/gpgv", "--status-fd", "1", "--keyring",
        "/usr/share/keyrings/ubuntu-archive-keyring.gpg", files[RELEASE]], text=True)
    check(re.findall(r"^\[GNUPG:\] VALIDSIG (\w+) ", status, re.M) == [SIGNER] and
          "\nCodename: resolute\n" in release and "\nSuite: resolute\n" in release, "archive signer or suite")
    record, = re.findall(r"^ ([a-f0-9]{64}) +(\d+) universe/binary-amd64/Packages\.xz$", release, re.M)
    check(record == (PINS[INDEX][1], str(PINS[INDEX][0])), "signed index identity")
    index = lzma.decompress(read_pin(files[INDEX], *PINS[INDEX]))
    _, row = index.split(b"\nPackage: apfsprogs\n")
    fields = dict(re.findall(r"^([\w-]+): (.+)$", row.split(b"\n\n", 1)[0].decode(), re.M))
    check((fields["Architecture"], fields["Version"], fields["Filename"], int(fields["Size"]), fields["SHA256"]) ==
          ("amd64", "0.2.1-4", DEB, *PINS[DEB]), "apfsprogs signed package record")
    read_pin(files[DEB], *PINS[DEB])
    return files[DEB]


def unpack(base, download):
    deb = resolve(base, download)
    # The host Python ABI stays on Noble. Do not extract the previous formatter.
    readers = WORK / "apfs-apt-noble-20240425"
    private(readers)
    packages = [deb]
    for name, (_, size, digest) in trusted_index().items():
        if name.startswith("apfsprogs_"):
            continue
        read_pin(readers / name, size, digest)
        packages.append(readers / name)
    out = base / "unpacked"
    out.mkdir(mode=0o700)
    for package in packages:
        subprocess.run(["/usr/bin/dpkg-deb", "-x", package, out], check=True)
    return out / "usr"


def verify_sequence(path, digest):
    st = path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
          and stat.S_IMODE(st.st_mode) == 0o400 and st.st_size == original.BLOCKS * original.PAGE,
          "expected new blank read-only file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        check(os.path.samestat(st, os.fstat(fd)), "blank file replaced")
        with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as view:
            check(sha256(view).hexdigest() == digest, "blank file digest")
            check(inspect_container(view)["sequential"], "unexpected checkpoint order")
            check(st.st_mtime_ns == os.fstat(fd).st_mtime_ns, "blank file changed")
    finally:
        os.close(fd)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--download", action="store_true")
    args = ap.parse_args()
    os.umask(0o077)
    check(sys.version_info[:2] == (3, 12) and os.getuid() != 0 and WORK == WORK.resolve()
          and WORK.is_dir() and WORK.stat().st_uid == os.getuid(), "expected unprivileged Ubuntu Noble WSL")
    os.environ["LC_ALL"] = "C"
    with tempfile.TemporaryDirectory(prefix="apfs-resolute-", dir=WORK) as tmp:
        os.environ["TMPDIR"] = tmp
        base = Path(tmp)
        tools = unpack(base, args.download)
        path = base / "empty.apfs"
        result = original.validate(path, tools, *original.create(path, original.BLOCKS, tools))
        verify_sequence(path, result["sha256"])
        result.update(scope="fresh blank regular file only", archive_signature=SIGNER,
                      packages_index=PINS[INDEX][1], noble_reader_index=INDEX_SHA,
                      packages={k: dict(version=v, sha256=h) for k, (v, h) in PACKAGES.items() if k != "apfsprogs"},
                      apple_compatibility_verified=False, boot_demonstrated=False)
        result["packages"]["apfsprogs"] = dict(version="0.2.1-4", sha256=PINS[DEB][1])
        output = Path(tempfile.mkdtemp(dir=WORK, prefix="apfs-resolute-blank-"))
        with (output / "fixture.json").open("x") as f:
            json.dump(result, f, indent=2)
            f.write("\n")
        os.link(path, output / "empty.apfs", follow_symlinks=False)
        path.unlink()
    print(json.dumps({"output": str(output), **result}, indent=2))


if __name__ == "__main__":
    main()
