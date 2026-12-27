"""Capture or verify the three local Noble inputs of the offline M3 APFS reader."""
import argparse
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from offline.apfs_fixture import packages as pkg

FOLDER = "round4/a03/noble-20240425"


def manifest():
    return "".join(f"{digest}  {FOLDER}/{name}\n"
                   for name, (_, digest) in sorted(pkg.NOBLE_PINS.items())).encode("ascii")


def create(root):
    """Generate an exact transport from the already authenticated local Packages."""
    target = root/FOLDER
    pkg.check(root.resolve(strict=True) == root and not target.exists(), "new Noble target required")
    target.parent.mkdir(parents=True, exist_ok=True)
    pkg.check(target.parent.resolve(strict=True) == target.parent, "unlinked output directory required")
    expected = pkg.trusted_index()
    release = pkg.pinned_bytes(Path(pkg.PREFIX+"InRelease"), pkg.NOBLE_PINS["InRelease"])
    keys = pkg.pinned_bytes(pkg.KEYRING, pkg.NOBLE_PINS[pkg.KEYRING.name])
    raw = pkg.pinned_bytes(Path(pkg.PREFIX+"universe_binary-amd64_Packages"),
                           (pkg.INDEX_SIZE, pkg.INDEX_SHA))
    packed = lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".noble-") as private:
        folder = Path(private)
        for name, contents in (("InRelease", release), (pkg.KEYRING.name, keys), (pkg.LOCAL_XZ, packed)):
            with (folder/name).open("xb") as out:
                out.write(contents)
                os.fchmod(out.fileno(), 0o400)
        pkg.check(pkg.trusted_index(archive=folder) == expected, "Noble package metadata drift")
        target.mkdir(mode=0o700)
        for name in pkg.NOBLE_PINS:
            (folder/name).rename(target/name)


def verify(root):
    entries = pkg.trusted_index(archive=root/FOLDER)
    return dict(scope="Ubuntu Noble 24.04 release, offline APFS reader only",
                signer=pkg.SIGNER, raw_packages_sha256=pkg.INDEX_SHA,
                raw_packages_bytes=pkg.INDEX_SIZE, package_records=sorted(entries),
                new_files=len(pkg.NOBLE_PINS), new_bytes=sum(size for size, _ in pkg.NOBLE_PINS.values()),
                manifest_sha256=sha256(manifest()).hexdigest())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--create", action="store_true", help="copy from the pinned original Noble host once")
    mode.add_argument("--delta-sums", action="store_true", help="verify and list only the three selected files")
    mode.add_argument("--verify", action="store_true", help="check the snapshot independently of host APT lists")
    cli.add_argument("root", type=Path, help="workspace containing "+FOLDER)
    opt = cli.parse_args()
    root = opt.root.absolute()
    if opt.create:
        create(root)
    result = verify(root)
    if opt.delta_sums:
        sys.stdout.buffer.write(manifest())
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, lzma.LZMAError) as exc:
        sys.exit(f"Noble snapshot refused. {exc}")
