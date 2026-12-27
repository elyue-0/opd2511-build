"""Read bounded, hash-pinned files. No network, signing or boot operations."""
from dataclasses import dataclass
from hashlib import file_digest, sha256, sha384
import json
from pathlib import Path
from zlib import crc32

from offline.root_contract import inventory

check = inventory.check
MEMBERS = json.loads(Path(__file__).with_name("members.json").read_bytes())
# Publication and same-file copies are documented in README.md.
KERNEL = "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9"
ROOTS = {
    "macOS": (5140184, 13150720, 1382, "ef4e4b368694cce627aeccdb55486e4f9603e52492377da80aae9011e96bcff6"),
    "cryptex1": (5111240, 13135040, 1404, "90816069386977fdd0877f76492fedc1a9437862cea0a37c9cd94071716c73b7"),
}
LEAVES = {
    "macOS.im4m": "13fc54925346c92869e18da688943bfed3048c9d6918c06f7476b38589d30ac3",
    "vm-macOS.im4m": "c99d3e2f5b67231cbd243d4beabb908ee9764e1ec4607b73cb23df5c4236b327",
    "cryptex1.im4m": "c7553bfbba7ce6c7e4daa147742ae28db65b3811e26d5617283f343bae1cf502",
    "vm-cryptex1.im4m": "c7553bfbba7ce6c7e4daa147742ae28db65b3811e26d5617283f343bae1cf502",
}


@dataclass(frozen=True)
class Model:
    product: str
    device: str
    chip: int
    board: int
    erase: int
    update: int
    customer: int
    prefix: str


MODELS = (
    Model("Mac17,11", "k114cap", 0x6050, 4, 61, 127, 193, ""),
    Model("VirtualMac2,1", "vma2macosap", 0xfe00, 0x20, 65, 131, 197, "vm-"),
)


def read(path, maximum, digest):
    with inventory.regular(path, maximum) as (stream, n):
        raw = stream.read(maximum+1)
        check(n == len(raw) and sha256(raw).hexdigest() == digest, f"{path.name} input drift")
        return raw


def member(raw, name):
    lock = MEMBERS[name]
    check(isinstance(raw, bytes) and len(raw) == lock["size"] and
          sha256(raw).hexdigest() == lock["sha256"] and
          sha384(raw).hexdigest() == lock["sha384"] and crc32(raw) == lock["crc32"],
          f"{name} member drift")


def anchors(stock):
    roots = {}
    with inventory.regular(stock/"kernelcache.decompressed", 124518400) as (f, size):
        check(size == 124518400 and file_digest(f, "sha256").hexdigest() == KERNEL, "stock kernel drift")
        for name, (a, b, length, digest) in ROOTS.items():
            f.seek(a)
            data = f.read(length)
            f.seek(b)
            check(data == f.read(length) and sha256(data).hexdigest() == digest, "pinned root mismatch")
            roots[name] = data
    return roots


def archive_members(folder):
    """Check the saved central directory inventory, without recontacting the CDN."""
    digest = "6982ab4ff711ab293b536fc37f89b670433c26743c05c6be72e990dcc8e4cb58"
    records = json.loads(read(folder/"central-index.json", 1 << 20, digest))
    entries = {record["name"]: record for record in records}
    check(len(records) == len(entries) == 1801, "central directory shape")
    for name, lock in MEMBERS.items():
        entry = entries[lock["path"]]
        check(all(entry[key] == lock[key] for key in ("size", "crc32", "offset")) and
              0 < entry["offset"] < entry["offset"] + entry["compressed"] < 27206093542,
              "range metadata mismatch " + name)
    for model in MODELS:
        targets = {n for n in entries if n.endswith("/apticket." + model.device + ".im4m")}
        expected = {MEMBERS[model.prefix + family + ".im4m"]["path"] for family in ROOTS}
        check(targets == expected, "unexpected named tickets " + model.device)
    return dict(central_inventory_sha256=digest, zip_members=len(entries), inspected_members=len(MEMBERS),
                inspected_bytes=sum(lock["size"] for lock in MEMBERS.values()),
                named_customer_tickets_checked_per_model=len(ROOTS))
