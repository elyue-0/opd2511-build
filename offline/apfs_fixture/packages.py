"""Pinned Ubuntu Noble utilities for the isolated empty-file test. No installation."""
from hashlib import sha256
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
from urllib.parse import unquote

WORK = Path(__file__).resolve().parents[3] / "m1-work"
SIGNER = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
INDEX_SHA = "687ffc969e7700137677b9cfe2f614ee2d638052a91a7c9bf31f3f6a3040a99a"
PACKAGES = {
    "apfsprogs": ("0+git20231203+ds-1", "c3c16be66b5f26ab3c472b4149fbe2ead0401c92fef42f74399bd0e40adc3970"),
    "libbfio1": ("20170123-6", "a86b4cfbe0fa471bbc189505b53ec3a497fbed7dce5df641b24bf04122b16057"),
    "libfsapfs1t64": ("20201107-1.1build2", "484d7922357a4adfb6b3a106d66b10f08980f49384388c8040de8d3d0582db33"),
    "python3-fsapfs": ("20201107-1.1build2", "1f8aafc790dc15c0a550d6bb5af864e6b9e064c8c4babb831ce02333bca9f985"),
}


def check(test, message):
    if not test:
        raise ValueError(message)


def trusted_index():
    prefix = "/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble_"
    release = Path(prefix+"InRelease")
    status = subprocess.check_output(["/usr/bin/gpgv", "--status-fd", "1", "--keyring",
        "/usr/share/keyrings/ubuntu-archive-keyring.gpg", release], text=True)
    check(re.findall(r"^\[GNUPG:\] VALIDSIG (\w+) ", status, re.M) == [SIGNER], "archive signer")
    record, = re.findall(r"^ ([a-f0-9]{64}) +(\d+) universe/binary-amd64/Packages$",
                         release.read_text(), re.M)
    index = Path(prefix+"universe_binary-amd64_Packages").read_bytes()
    check(record == (INDEX_SHA, str(len(index))) and sha256(index).hexdigest() == INDEX_SHA, "index")
    entries = {}
    for name, (version, digest) in PACKAGES.items():
        row = index.split(b"\nPackage: "+name.encode()+b"\n", 1)[1].split(b"\n\n", 1)[0]
        fields = dict(re.findall(r"^([\w-]+): (.+)$", row.decode(), re.M))
        file = f"{name}_{version}_amd64.deb"
        check(fields["Architecture"] == "amd64" and fields["Version"] == version and
              fields["SHA256"] == digest and fields["Filename"].startswith("pool/universe/") and
              Path(fields["Filename"]).name == file, "package identity "+name)
        entries[file] = (fields["Filename"], int(fields["Size"]), digest)
    return entries


def unpack(work, offline):
    entries = trusted_index()
    cache = WORK / "apfs-apt-noble-20240425"
    if not cache.exists():
        check(not offline, "pinned DEBs absent in offline mode")
        fresh = work / "download"
        fresh.mkdir(mode=0o700)
        apt = ["/usr/bin/apt-get", "-q", "-o", "Acquire::Retries=1", "-o", "Acquire::http::Timeout=15"]
        args = ["download", *(k+":amd64="+v for k, (v, _) in PACKAGES.items())]
        locations = subprocess.check_output([*apt, "--print-uris", *args], cwd=fresh, text=True)
        expected = {"http://archive.ubuntu.com/ubuntu/"+v[0] for v in entries.values()}
        check({unquote(shlex.split(line)[0]) for line in locations.splitlines()} == expected,
              "unexpected package origin")
        subprocess.run([*apt, *args], cwd=fresh, stdout=subprocess.PIPE, timeout=100, check=True)
        packages = fresh
    else:
        packages = cache
    info = packages.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077 and
          {f.name for f in packages.iterdir()} == set(entries), "package directory")
    for file, (_, size, digest) in entries.items():
        p = packages / file
        st = p.lstat()
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == size and
              sha256(p.read_bytes()).hexdigest() == digest, "package digest "+file)
    if packages != cache:
        check(not cache.exists(), "concurrent package creation")
        packages.rename(cache)
    for file in entries:
        subprocess.run(["/usr/bin/dpkg-deb", "-x", cache/file, work/"tools"], check=True)
    return work / "tools/usr"
