"""Read the sealed OPD2511 Android v4 vendor image entirely in memory.

This supports only the stock single PLATFORM ramdisk, legacy LZ4, newc and
ELF64 little-endian AArch64 modules. No archive path is opened or extracted.
"""
import ctypes
from struct import unpack_from

from physical.check import need


def aligned(n, step=4096):
    return (n + step - 1) & -step


def split_vendor(image):
    need(len(image) >= 4096 and image[:8] == b"VNDRBOOT", "vendor header")
    version, page, _, _, size = unpack_from("<5I", image, 8)
    hdr, dtb, _, table, count, stride, cfg = unpack_from("<IIQ4I", image, 2096)
    need((version, page, hdr, table, count, stride) == (4, 4096, 2128, 108, 1, 108)
         and size and dtb, "stock vendor layout")
    trees = page + aligned(size)
    entries = trees + aligned(dtb)
    need(entries + aligned(table) + cfg <= len(image)
         and unpack_from("<3I", image, entries) == (size, 0, 1), "single PLATFORM ramdisk")
    return image[page:page+size], image[trees:trees+dtb]


def dtbs(blob):
    offset = 0
    while offset < len(blob):
        need(offset + 40 <= len(blob), "short DTB")
        magic, size = unpack_from(">II", blob, offset)
        need(magic == 0xd00dfeed and 40 <= size <= len(blob) - offset, "vendor DTB bounds")
        yield blob[offset:offset+size]
        offset += size


def overlays(image):
    need(len(image) >= 32, "short DTBO image")
    magic, total, hdr, size, count, first, page, version = unpack_from(">8I", image)
    need(magic == 0xd7b7ab1e and (hdr, size, first, page, version) == (32, 32, 32, 4096, 0)
         and count and first + size*count <= total <= len(image), "stock DTBO table")
    prev = first + size*count
    for i in range(count):
        length, pos = unpack_from(">II", image, first+i*size)
        need(pos >= prev and 40 <= length <= total - pos
             and unpack_from(">II", image, pos) == (0xd00dfeed, length), "DTBO bounds")
        yield image[pos:pos+length]
        prev = pos + length


def ramdisk(blob):
    need(blob[:4] == b"\x02\x21\x4c\x18", "legacy LZ4")
    decode = ctypes.CDLL("liblz4.so.1").LZ4_decompress_safe
    decode.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int)
    decode.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(8 << 20)
    result = bytearray()
    offset = 4
    while offset < len(blob):
        need(offset + 4 <= len(blob), "short LZ4 length")
        size, = unpack_from("<I", blob, offset)
        offset += 4
        need(0 < size <= min(9 << 20, len(blob) - offset), "LZ4 block bounds")
        n = decode(blob[offset:offset+size], buf, size, len(buf))
        need(n > 0 and len(result) + n <= 96 << 20, "stock LZ4 decode limit")
        result.extend(buf[:n])
        offset += size
    return result


def module_files(archive, names):
    wanted = {b"lib/modules/" + name.encode("ascii"): name for name in names}
    result = {}
    pos = 0
    while True:
        need(archive[pos:pos+6] == b"070701" and pos + 110 <= len(archive), "newc header")
        mode, length, size = (int(archive[pos+i:pos+i+8], 16) for i in (14, 54, 94))
        name = bytes(archive[pos+110:pos+110+size])
        start = aligned(pos+110+size, 4)
        pos = aligned(start+length, 4)
        need(0 < size <= 4096 and name.endswith(b"\0") and name.count(b"\0") == 1
             and length >= 0 and pos <= len(archive), "newc bounds")
        if name == b"TRAILER!!!\0":
            need(not length and not any(archive[pos:]), "newc tail")
            break
        key = wanted.get(name[:-1])
        if key is not None:
            need(key not in result and mode & 0o170000 == 0o100000, "ambiguous module")
            result[key] = bytes(archive[start:start+length])
    need(result.keys() == set(names), "incomplete vendor files")
    return result


def modinfo(elf):
    need(len(elf) >= 64 and elf[:7] == b"\x7fELF\x02\x01\x01"
         and unpack_from("<HH", elf, 16) == (1, 183), "expected AArch64 ELF64 relocatable")
    table, = unpack_from("<Q", elf, 40)
    stride, count, strings = unpack_from("<HHH", elf, 58)
    need(stride == 64 and 0 < strings < count and table + count*stride <= len(elf), "ELF sections")

    def data(index):
        pos, size = unpack_from("<QQ", elf, table+index*stride+24)
        need(pos+size <= len(elf), "ELF payload")
        return elf[pos:pos+size]

    names = data(strings)
    infos = []
    for idx in range(count):
        offset, typ = unpack_from("<II", elf, table+idx*stride)
        need(offset < len(names), "ELF section name")
        if names.startswith(b".modinfo\0", offset):
            need(typ == 1, "ELF .modinfo section")
            infos.append(data(idx))
    need(len(infos) == 1 and infos[0].endswith(b"\0"), "ELF module metadata")
    return [item.decode("ascii") for item in infos[0].split(b"\0") if item]
