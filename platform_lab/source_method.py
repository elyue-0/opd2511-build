"""Read one non-secret algorithm name from the matched, local DeviceTree.

Only the exact uncompressed tree from the matching IPSW is accepted. No
machine type, identity, trust material, nonce or policy enters the guest.
"""
from hashlib import sha256
from pathlib import Path
import struct

NAME = "crypto-hash-method"
VALUE = b"sha2-384\0"
TREE = "b9a50b3f7699d8d8718b844cda246b3e3232aeee812f2216367502f48b6e644d"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def extract(path):
    path = Path(path)
    check(path.stat().st_size == 897420, "source ADT size")
    data = path.read_bytes()
    check(sha256(data).hexdigest() == TREE, "source ADT pin")
    found = []
    at = 0

    def walk(parent, depth):
        nonlocal at
        count, children = struct.unpack_from("<II", data, at)
        at += 8
        check(0 < count <= 10000 and children < 10000 and depth <= 32, "source ADT shape")
        values = {}
        for _ in range(count):
            key, size = struct.unpack_from("<32sI", data, at)
            at += 36
            key = key.rstrip(b"\0")
            size &= 0xffffff
            check(at + size <= len(data) and key not in values, "source property")
            values[key] = data[at:at+size]
            at += (size + 3) & -4
        name = values[b"name"].rstrip(b"\0")
        here = parent + (name,)
        if here == (b"device-tree", b"chosen"):
            found.append(values[NAME.encode("ascii")])
        for _ in range(children):
            walk(here, depth+1)

    walk((), 0)
    check(at == len(data) and found == [VALUE], "source chosen algorithm declaration")
    return NAME, found[0]


def metadata(value):
    check(value == VALUE, "algorithm declaration drift")
    return dict(build="26C5035r", source_adt_sha256=TREE, name=NAME, value=value[:-1].decode("ascii"))
