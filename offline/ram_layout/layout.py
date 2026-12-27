"""QEMU-only, uncompressed RAMDisk range in the existing contiguous guest window.

args_pa is the trusted 16K-aligned end of the loaded kernel from entry.load_image.
Pass the original 0x480-byte arguments, unmodified ADT and a byte count to bind.
No disk content is created or read. A caller must separately supply and verify
the corresponding payload, zero tail padding, actual EFI allocation and map.
"""
from dataclasses import dataclass
import struct

from m1.kernel_audit import LINK, BLOCK, WINDOW, LIMIT, require
from platform_lab.volatile import _parse, verify_adt

PAGE = 4096
ALIGN = 16384
LARGE_WINDOW = 512 << 20
# This profile binds only a byte count. Provenance and host read-only access
# must be verified by the caller before using the planned guest range.
RESTORE_WINDOW = 768 << 20
RESTORE_BYTES = 368 << 20
DRAM = 0x40000000
# Same three synthetic QEMU RAM apertures accepted by chain/load.inc.
BANKS = {1<<30: 0x48000000, 4<<30: 0x108000000, 34<<30: 0x886000000}
PATH = "/chosen/memory-map"
EMPTY = struct.pack("<II32sI12s", 1, 0, b"name", 11, b"memory-map\0")
PREFIX = struct.pack("<I", 2) + EMPTY[4:] + struct.pack("<32sI", b"RAMDisk", 16)
EXTRA = len(PREFIX)+16-len(EMPTY)


@dataclass(frozen=True)
class Placement:
    pa: int
    args: int
    tree_pa: int
    rd_pa: int
    rd_bytes: int
    top: int
    limit: int
    window: int

    @property
    def used(self):
        return self.top - self.pa


def _align(n, size):
    return (n+size-1) & -size


def _end(base, size):
    require(type(base) is int and type(size) is int and
            0 < size <= LIMIT and 0 <= base <= LIMIT-size, "invalid or wrapping span")
    return base+size


def original_tree(tree, *, window=WINDOW):
    """Strictly invert the one property added by bind, retaining every other byte."""
    props = _parse(tree).get(PATH, {})
    require(props.keys()=={"RAMDisk"} and len(props["RAMDisk"])==16, "expected single RAMDisk <QQ>")
    field = PREFIX+props["RAMDisk"]
    require(tree.count(field)==1, "noncanonical or ambiguous RAMDisk node")
    original = tree.replace(field, EMPTY, 1)
    _platform(original,window)
    if window == RESTORE_WINDOW:
        base, n = struct.unpack("<QQ",props["RAMDisk"])
        require(n==RESTORE_BYTES and not base%PAGE and 0x108004000 < base and
                _end(base,n)<=0x108004000+window-BLOCK, "unexpected restore disk property")
    return original


def _platform(tree,window):
    nodes = _parse(tree)
    chosen = nodes.get("/chosen", {})
    verify_adt(tree, method="crypto-hash-method" in chosen)
    require(tree.count(EMPTY)==1, "expected exactly one empty memory-map")
    size, = struct.unpack("<Q", chosen["dram-size"])
    require(type(window) is int and
            (window==WINDOW or (window in (LARGE_WINDOW,RESTORE_WINDOW) and size==4<<30)),
            "unsupported QEMU aperture")
    require(size in BANKS and chosen["darwinboot-memory-size"]==struct.pack("<Q",window),
            "virtual memory sizes")
    return size


def plan(blob, tree, args_pa, disk_bytes, *, reserved=(), bootstrap=None, window=WINDOW):
    """Check the original arguments and return the extended layout.

    Exclude each supplied (start, byte_count) from the whole owned range,
    including the alignment prefix. bootstrap is the optional TTBR0 root PA.
    """
    require(type(blob) is bytes and len(blob)==0x480, "boot_args size")
    size = _platform(tree,window)
    prefix = BANKS[size]
    pa = prefix + (LINK & (BLOCK-1))
    if window == RESTORE_WINDOW:
        # Compare the unrounded length so a short input cannot pass via page padding.
        require(pa==0x108004000 and disk_bytes==RESTORE_BYTES, "restore profile address or byte count")
    stop = _end(pa, window)
    require(stop <= DRAM+size and prefix >= DRAM, "window outside guest")
    require(type(args_pa) is int and pa < args_pa < stop and not args_pa % ALIGN,
            "kernel extent or boot_args alignment")
    require(struct.unpack_from("<HHIQQQ",blob)==(2,2,0,LINK,pa,window) and
            struct.unpack_from("<QQ",blob,0x470)==(0,window), "boot_args header or window")
    video = struct.unpack_from("<6Q",blob,0x28)
    if any(video):
        require(video[1:]==(1,3200,800,600,32) and DRAM<=video[0] and not video[0]%PAGE
                and _end(video[0],3200*600)<=BANKS[1<<30], "guest ramfb range")
    for base,n in reserved:
        require(_end(base,n)<=prefix or base>=stop, "reserved memory in guest window")
    if bootstrap is not None:
        require(type(bootstrap) is int and pa<=bootstrap and not bootstrap%PAGE and
                _end(bootstrap,34*PAGE)<=args_pa, "bootstrap pages cross kernel boundary")
    tree_pa = args_pa+PAGE
    require(struct.unpack_from("<QI",blob,0x60)==(LINK+tree_pa-pa,len(tree)) and
            struct.unpack_from("<Q",blob,32)[0]==_align(tree_pa+len(tree),ALIGN), "input ADT or top")
    # DarwinBoot PlaceImage, with zero-size trust caches, addons and policies.
    require(len(tree)+EXTRA <= 3*PAGE, "expanded ADT exceeds host limit")
    rd_pa = _align(tree_pa+len(tree)+EXTRA,PAGE)
    _end(rd_pa,disk_bytes)
    rd_bytes = _align(disk_bytes,PAGE)
    # IOFindBSDRoot uses a uint32 page count. memdev.c also shifts that
    # count by 12 before widening it, so its byte length must not wrap.
    require(rd_bytes <= 0xffffffff << 12 and rd_bytes < 1<<32, "memory device length")
    top = _align(_end(rd_pa,rd_bytes),ALIGN)
    # The first translation covers whole 2 MiB blocks starting at the aligned prefix.
    # DarwinBoot also insists on leaving a full block after all loaded data.
    limit = min(prefix+window,stop-BLOCK)
    require(top<=limit, "RAMDisk exceeds guest bootstrap or loader limit")
    return Placement(pa,args_pa,tree_pa,rd_pa,rd_bytes,top,limit,window)


def bind(blob, tree, args_pa, disk_bytes, *, reserved=(), bootstrap=None, window=WINDOW):
    """Return new immutable (boot_args, ADT, placement), preserving the inputs."""
    p = plan(blob,tree,args_pa,disk_bytes,reserved=reserved,bootstrap=bootstrap,window=window)
    new = tree.replace(EMPTY, PREFIX+struct.pack("<QQ",p.rd_pa,p.rd_bytes), 1)
    require(original_tree(new,window=window)==tree, "memory-map insertion")
    out = bytearray(blob)
    struct.pack_into("<Q",out,32,p.top)
    struct.pack_into("<I",out,0x68,len(new))
    return bytes(out),new,p


def verify(blob, tree, args_pa, disk_bytes, *, reserved=(), bootstrap=None, window=WINDOW):
    """Recompute expected arguments and property using the trusted kernel end."""
    require(type(blob) is bytes and len(blob)==0x480, "boot_args size")
    old = original_tree(tree,window=window)
    _end(args_pa, PAGE+len(old)+ALIGN)
    before = bytearray(blob)
    struct.pack_into("<Q",before,32,_align(args_pa+PAGE+len(old),ALIGN))
    struct.pack_into("<I",before,0x68,len(old))
    expected, rebuilt, p = bind(bytes(before),old,args_pa,disk_bytes,
                                reserved=reserved,bootstrap=bootstrap,window=window)
    require((blob,tree)==(expected,rebuilt), "RAMDisk location, length or top mismatch")
    return p
