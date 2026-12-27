"""Pinned Ubuntu Noble utilities for the isolated empty-file test. No installation."""
from hashlib import sha256
import lzma
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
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


PREFIX = "/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble_"
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
NOBLE_ENV = "OPD_NOBLE_INDEX"
INDEX_SIZE = 73379142
LOCAL_XZ = "Packages.local.xz"
# A local transport encoding. Only the decompressed Packages bytes are
# compared to the signed entry, never to the publisher's separate .xz file.
NOBLE_PINS = {
    "InRelease": (255850, "cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0"),
    KEYRING.name: (3607, "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31"),
    LOCAL_XZ: (15037876, "ddd7713057113876bcf3a9c01b2d5130d6238574f69f5f7232dab66c38e084ee"),
}


def pinned_bytes(path, expected):
    size, digest = expected
    info = path.lstat()
    check(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
          and info.st_nlink == 1 and info.st_size == size, "Noble file or size " + path.name)
    with path.open("rb") as src:
        check(os.path.samestat(info, os.fstat(src.fileno())), "changed Noble file")
        raw = src.read(size+1)
    check(len(raw) == size and sha256(raw).hexdigest() == digest, "Noble digest " + path.name)
    return raw


def signed_record(release, keyring):
    status = subprocess.check_output(["/usr/bin/gpgv", "--status-fd", "1", "--keyring",
        keyring, release], text=True)
    check(re.findall(r"^\[GNUPG:\] VALIDSIG (\w+) ", status, re.M) == [SIGNER], "archive signer")
    record, = re.findall(r"^ ([a-f0-9]{64}) +(\d+) universe/binary-amd64/Packages$",
                         release.read_text(), re.M)
    return record


def archived_index(folder):
    # Compare the signed message and the entire public keyring to local pins,
    # then give gpgv the same bytes in a private directory, with its real clock.
    folder = Path(folder)
    with tempfile.TemporaryDirectory(prefix="noble-signature-") as tmp:
        release, keys = Path(tmp)/"InRelease", Path(tmp)/KEYRING.name
        for path in (release, keys):
            path.write_bytes(pinned_bytes(folder/path.name, NOBLE_PINS[path.name]))
        record = signed_record(release, keys)
    check(record == (INDEX_SHA, str(INDEX_SIZE)), "signed Noble index identity")
    packed = pinned_bytes(folder/LOCAL_XZ, NOBLE_PINS[LOCAL_XZ])
    codec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=32 << 20)
    index = codec.decompress(packed, max_length=INDEX_SIZE+1)
    check(codec.eof and not codec.unused_data and len(index) == INDEX_SIZE, "Noble XZ framing")
    return record, index


def trusted_index(*, archive=None):
    if archive is None:
        record = signed_record(Path(PREFIX+"InRelease"), KEYRING)
        index = Path(PREFIX+"universe_binary-amd64_Packages").read_bytes()
    else:
        record, index = archived_index(archive)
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
    archive = os.environ.get(NOBLE_ENV)
    check(archive is None or (offline and Path(archive).is_absolute()), "offline absolute Noble path required")
    entries = trusted_index(archive=archive)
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
