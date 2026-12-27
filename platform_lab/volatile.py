"""Accept only the locked UniXNU cold-start CHRP bank on the QEMU virt fixture."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
import zlib


SOURCES = {
    "__init__.py": "c6ae444a32411f12494607894581cc27d6bfec49c2f5712fe47a26cece5d1007",
    "devicetree.py": "7dff66a152ee856d02b68e0cfc72638d9ff9f591006c84c700d34bb71ac7674d",
    "util.py": "4ea3213a727fc52760791b48ea45699ce074b4f8dc8bc5c7131b54ef277a95c5",
}
BANK_SHA = "3c6e675b2f28d917c292a325131c6c868d6ddb82ed8a74fd90c607cdb7fb3525"
META = {"nvram-bank-size": 8192, "nvram-bank-count": 1, "nvram-current-bank": 0}
DATA = "nvram-proxy-data"
KEYS = {*META, DATA}
CELLS = {"#address-cells": struct.pack("<I", 2), "#size-cells": struct.pack("<I", 2)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _bank(props):
    require(props.keys() == KEYS, "unexpected bank fields")
    for name, number in META.items():
        require(props[name] == struct.pack("<I", number), "invalid " + name)
    data = props[DATA]
    require(len(data) == META["nvram-bank-size"], "bank length")
    at = 0
    for key, size in ((b"nvram", 32), (b"common", 2064), (b"free", 6096)):
        sig, checksum, blocks, name = struct.unpack_from("<BBH12s", data, at)
        require(sig == 0x70 and name == key.ljust(12, b"\0"), "CHRP header")
        require(blocks * 16 == size and at + size <= len(data), "CHRP partition bounds")
        total = sig + sum(data[at+2:at+16])
        while total > 255:
            total = (total & 255) + (total >> 8)
        require(total == checksum, "CHRP header checksum")
        if not at:
            require(struct.unpack_from("<I", data, 16)[0] == zlib.adler32(data[20:]), "CHRP Adler32")
        # The provider supplies a cold bank with no stored variables or other payload.
        require(not any(data[at+(20 if not at else 16):at+size]), "unexpected CHRP payload")
        at += size
    require(at == len(data) and sha256(data).hexdigest() == BANK_SHA, "unrecognized CHRP bank")
    return dict(scope="qemu-virt-only", format="CHRP-v1", bank_bytes=len(data), bank_sha256=BANK_SHA,
                common_bytes=2048, initial_variables=0, persistent_controller=False)


def qemu_inputs(uni):
    """Return unmodified /chosen property pairs and one encoded root /options node."""
    scripts = Path(uni).resolve() / "scripts"
    for name, expected in SOURCES.items():
        require(sha256((scripts / "unixnu" / name).read_bytes()).hexdigest() == expected,
                "UniXNU source drift: " + name)
    sys.path.insert(0, str(scripts))
    try:
        from unixnu import devicetree as dt
    finally:
        sys.path.pop(0)
    require(Path(dt.__file__).resolve() == scripts / "unixnu/devicetree.py", "wrong UniXNU module")
    pairs = dt.empty_nvram_proxy()
    require(len(pairs) == 4, "unexpected bank property count")
    _bank(dict(pairs))
    return pairs, dt.node("options")


def _parse(data):
    """Bounded reader for the unflagged single-CPU virt ADT emitted by adt/adt.py."""
    require(type(data) is bytes and 0 < len(data) <= 3 * 4096, "virt ADT size")
    pos, tree = 0, {}

    def take(n):
        nonlocal pos
        pos += n
        require(pos <= len(data), "truncated ADT")
        return data[pos-n:pos]

    def visit(parent, depth):
        require(depth <= 2, "unexpected ADT depth")
        count, children = struct.unpack("<II", take(8))
        props = {}
        for _ in range(count):
            raw, n = struct.unpack("<32sI", take(36))
            key = raw.rstrip(b"\0")
            require(0 < len(key) <= 31 and b"\0" not in key, "invalid property")
            key = key.decode("ascii")
            require(key not in props, "duplicate property")
            props[key] = take(n)
            require(not any(take(-n % 4)), "invalid property padding")
        name = props.pop("name", b"")
        require(len(name) > 1 and name.endswith(b"\0") and b"\0" not in name[:-1] and b"/" not in name,
                "invalid node")
        require(depth or name == b"device-tree\0", "wrong root")
        path = parent + "/" + name[:-1].decode("ascii") if depth else ""
        require(path not in tree, "duplicate node")
        tree[path] = props
        for _ in range(children):
            visit(path, depth+1)

    visit("", 0)
    require(pos == len(data), "trailing ADT data")
    return tree


def verify_adt(tree, *, method=False):
    """Validate only the explicit volatile-platform profile. No device/user values accepted."""
    t = _parse(tree)
    expected = {
        "": {"model", "compatible", *CELLS},
        "/chosen": {"random-seed", "dram-base", "dram-size", "darwinboot-memory-size", *KEYS},
        "/chosen/memory-map": set(), "/chosen/manifest-properties": set(), "/options": set(),
        "/cpus": set(), "/cpus/cpu0": {"state", "reg", "device_type", "compatible",
                                       "timebase-frequency", "bus-frequency", "clock-frequency"},
        "/defaults": {"vmm-present"}, "/product": {"product-name", "model"},
        "/arm-io": {"device_type", "ranges", *CELLS}, "/arm-io/intc": {"compatible", "reg"},
    }
    if method:
        from platform_lab.source_method import NAME, metadata
        expected["/chosen"].add(NAME)
    require(t.keys() == expected.keys() and all(t[k].keys() == names for k, names in expected.items()),
            "unexpected or missing virt nodes/properties")
    for path in ("", "/arm-io"):
        require(all(t[path][k] == value for k, value in CELLS.items()), "expected LE32 2+2 cells")
    require(t[""] == {**CELLS, "model": b"qemu-entry-fixture\0", "compatible": b"linux,dummy-virt\0"}
            and t["/product"] == {"product-name": b"QEMU virt\0", "model": b"linux,dummy-virt\0"}
            and t["/defaults"]["vmm-present"] == struct.pack("<I", 1)
            and t["/arm-io"]["device_type"] == b"qemu-virt\0"
            and t["/arm-io/intc"]["compatible"] == b"arm,gic-v3\0", "wrong platform")
    require(t["/arm-io"]["ranges"] == struct.pack("<3Q", 0, 0x08000000, 0x1000000) and
            t["/arm-io/intc"]["reg"] == struct.pack("<4Q", 0, 0x10000, 0xa0000, 0xf60000),
            "unexpected virt GIC layout")
    chosen, cpu = t["/chosen"], t["/cpus/cpu0"]
    require(len(chosen["random-seed"]) == 256 and chosen["dram-base"] == struct.pack("<Q", 0x40000000)
            and len(chosen["dram-size"]) == len(chosen["darwinboot-memory-size"]) == 8, "virt memory shape")
    require(cpu["reg"] == bytes(4) and cpu["device_type"] == b"cpu\0" and cpu["state"] == b"running\0"
            and cpu["compatible"].endswith(b"\0") and b"\0" not in cpu["compatible"][:-1]
            and all(len(cpu[k]) == 4 and any(cpu[k]) for k in
                    ("timebase-frequency", "clock-frequency", "bus-frequency")), "virt CPU shape")
    report = _bank({k: chosen[k] for k in KEYS})
    if method:
        report["algorithm_source"] = metadata(chosen[NAME])
    return dict(report, address_cells=2, size_cells=2, adt_bytes=len(tree))
