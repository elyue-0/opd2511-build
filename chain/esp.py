"""Deterministic transient FAT16 ESP for the 768 MiB ArmVirt configuration.

build(temp, efi, buf) exclusively creates esp.raw in a private temporary
directory. verify(temp, efi, buf) checks the whole file. manifest(efi, buf)
recomputes the same record without a backing file. Call all three with the
pre-GOP payload, before the guest fills in the framebuffer arguments.
"""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat
import struct

SECTOR = 512
SPC = 32
CLUSTER = SECTOR * SPC
DISK = 640 << 20
LBA = 2048
SECTORS = DISK // SECTOR - LBA
RESERVED = 32
FAT_SECTORS = 160
ROOT_ENTRIES = 512
FAT = (LBA + RESERVED) * SECTOR
ROOT = FAT + 2 * FAT_SECTORS * SECTOR
DATA = ROOT + ROOT_ENTRIES * 32
IMAGE = DATA + 3 * CLUSTER
PAYLOAD = 0x1f7fc000
LABEL = b"ARMVIRT ESP"
NAME = "esp.raw"


def _check(ok, reason):
    if not ok:
        raise ValueError(reason)


def _chs(lba):
    cylinder, rem = divmod(lba, 255*63)
    head, sector = divmod(rem, 63)
    return bytes((head, (sector+1) | ((cylinder >> 2) & 0xc0), cylinder & 255))


def _header(efi, buf):
    _check(type(efi) is bytes and 0 < len(efi) <= CLUSTER, "EFI must fit one cluster")
    _check(type(buf) in (bytes,bytearray) and len(buf)==PAYLOAD, "wrong ArmVirt payload length")
    clusters = (DISK-DATA)//CLUSTER
    _check(4085 <= clusters < 65525 and (clusters+2)*2 <= FAT_SECTORS*SECTOR and
           not PAYLOAD%CLUSTER and IMAGE+PAYLOAD <= DISK, "FAT16 geometry")
    b = bytearray(IMAGE)
    # A single MBR EFI System Partition, no host mount or boot code.
    struct.pack_into("<I",b,440,0x564d4553)
    struct.pack_into("<B3sB3sII",b,446,0x80,_chs(LBA),0xef,_chs(LBA+SECTORS-1),LBA,SECTORS)
    v = LBA*SECTOR
    struct.pack_into("<3s8sHBHBHHBHHHII",b,v,b"\xeb\x3c\x90",b"ARMVIRT ",
                     SECTOR,SPC,RESERVED,2,ROOT_ENTRIES,0,0xf8,FAT_SECTORS,63,255,LBA,SECTORS)
    struct.pack_into("<BBBI11s8s",b,v+36,0x80,0,0x29,0x564d4631,LABEL,b"FAT16   ")
    for start in (0,v):
        struct.pack_into("<H",b,start+510,0xaa55)

    # Clusters 2,3,4 are the directories and EFI binary. IMAGE.BIN uses
    # one contiguous chain starting at 5. Unused FAT entries remain free.
    struct.pack_into("<5H",b,FAT,0xfff8,0xffff,0xffff,0xffff,0xffff)
    end = 5 + PAYLOAD//CLUSTER
    for i in range(5,end):
        struct.pack_into("<H",b,FAT+2*i,i+1 if i+1<end else 0xffff)
    second = FAT + FAT_SECTORS*SECTOR
    b[second:ROOT] = b[FAT:second]

    def entry(directory, index, name, attr, first, size=0):
        # Fixed FAT date 1980-01-01, midnight. Only short 8.3 names.
        struct.pack_into("<11sBBB7HI",b,directory+32*index,name.ljust(11,b" "),attr,0,0,
                         0,0x21,0x21,0,0,0x21,first,size)

    entry(ROOT,0,LABEL,0x08,0)
    entry(ROOT,1,b"EFI",0x10,2)
    entry(ROOT,2,b"IMAGE   BIN",0x21,5,PAYLOAD)
    for i in (2,3):
        pos = DATA + (i-2)*CLUSTER
        entry(pos,0,b".",0x10,i)
        entry(pos,1,b"..",0x10,0 if i==2 else 2)
    entry(DATA,2,b"BOOT",0x10,3)
    entry(DATA+CLUSTER,2,b"BOOTAA64EFI",0x21,4,len(efi))
    b[DATA+2*CLUSTER:DATA+2*CLUSTER+len(efi)] = efi
    return b


@contextmanager
def _private(temp):
    _check(isinstance(temp,Path) and temp.absolute()==temp.resolve(strict=True),
           "expected direct temporary directory")
    fd = os.open(temp,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        _check(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700, "private directory required")
        yield fd
    finally:
        os.close(fd)


def _sealed(s):
    _check(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o400 and
           s.st_uid==os.getuid() and s.st_nlink==1 and s.st_size==DISK, "unexpected ESP file")


def build(temp, efi, buf):
    header = _header(efi,buf)
    with _private(temp) as directory:
        def create(name, flags):
            return os.open(name,flags|os.O_NOFOLLOW,0o600,dir_fd=directory)
        with open(NAME,"xb",opener=create) as f:
            _check(f.write(header)==IMAGE and f.write(buf)==PAYLOAD, "short ESP write")
            f.flush()
            # Sparse tail contains only free data clusters.
            f.truncate(DISK)
            os.fchmod(f.fileno(),0o400)
            os.fsync(f.fileno())
            _sealed(os.fstat(f.fileno()))
        os.fsync(directory)
    return temp/NAME


def manifest(efi, buf):
    h = sha256(_header(efi,buf))
    h.update(buf)
    zeros = bytes(1<<20)
    left = DISK-IMAGE-PAYLOAD
    while left:
        chunk = min(left,len(zeros))
        h.update(memoryview(zeros)[:chunk])
        left -= chunk
    return dict(format="raw",bytes=DISK,sha256=h.hexdigest(),partition_type=0xef,
                partition_lba=LBA,sector_bytes=SECTOR,fat_bits=16,cluster_bytes=CLUSTER,
                efi_sha256=sha256(efi).hexdigest(),payload_sha256=sha256(buf).hexdigest(),
                payload_offset=IMAGE,payload_bytes=PAYLOAD)


def verify(temp, efi, buf):
    with _private(temp) as directory:
        # Pin and check the inode without opening a possible pipe or device.
        fd = os.open(NAME,os.O_PATH|os.O_NOFOLLOW,dir_fd=directory)
        try:
            s = os.fstat(fd)
            _sealed(s)
            h = sha256()
            with open(f"/proc/self/fd/{fd}","rb") as f:
                _check(os.path.samestat(s,os.fstat(f.fileno())), "ESP identity")
                for block in iter(lambda:f.read(1<<20),b""):
                    h.update(block)
            after = os.stat(NAME,dir_fd=directory,follow_symlinks=False)
            _sealed(after)
            _check(os.path.samestat(s,after) and s.st_ctime_ns==after.st_ctime_ns, "ESP replaced")
        finally:
            os.close(fd)
    expected = manifest(efi,buf)
    _check(h.hexdigest()==expected["sha256"],"ESP content drift")
    return expected
