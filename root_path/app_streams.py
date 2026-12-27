"""Verify all data-hash records on the pinned, already authenticated App payload."""
from collections import defaultdict
from contextlib import contextmanager
import ctypes as c
from hashlib import sha256
from pathlib import Path
import stat
import subprocess
import tempfile

from .app_seal import B, check, read
from .volume import decode_inline, inputs

ZBM = inputs.LAB / ("apfs-fixture-nJVfk6HV/public-format-1C6oCxjq/declarations/"
                    "usr/src/linux-apfs-rw-0.3.2-0ubuntu5")
LOCKS = {
    "libzbitmap.c": "2fbc12ca17ebcead9c7e2a04778afb3445dfa62e529826763150a0b84ecb7bc0",
    "libzbitmap.h": "e3efefa85417c7ea42ec08cda3758b157b7b47a83ca33b47976ac8e1f842ca2e",
}


@contextmanager
def decoder(source):
    # Reuse only the pinned userspace-compatible decompressor. No kernel
    # module, install step, mount, or modifications to the declarations.
    with tempfile.TemporaryDirectory() as work:
        for name, digest in LOCKS.items():
            data = inputs.regular(source/name, 64 << 10)
            check(sha256(data).hexdigest() == digest, "LZBITMAP source drift")
            (Path(work)/name).write_bytes(data)
        subprocess.run(["/usr/bin/clang-22", "-std=c11", "-O2", "-fPIC", "-shared", "-Werror",
                        "-Wall", "-Wextra", "-include", "stdint.h", "-include", "stddef.h",
                        "-include", "stdbool.h", "-include", "string.h", "libzbitmap.c", "-o", "zbm.so"],
                       check=True, timeout=30, cwd=work,
                       env={"PATH": "/usr/bin:/bin", "HOME": work, "TMPDIR": work, "LC_ALL": "C"})
        decode = c.CDLL(str(Path(work)/"zbm.so")).zbm_decompress
        decode.argtypes = (c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t))
        decode.restype = c.c_int

        def run(chunk, size):
            check(chunk.startswith(b"ZBM\t") and 0 < size <= 65536, "LZBITMAP chunk bounds")
            dest, out = c.create_string_buffer(size), c.c_size_t()
            check(decode(dest, size, chunk, len(chunk), c.byref(out)) == 0 and out.value == size,
                  "LZBITMAP decode or length")
            return dest.raw

        yield run


def expand(data, length, decode):
    check(0 < length <= 6 << 20, "App logical size")
    count = (length + 65535)//65536
    offsets = read(f"<{count+1}I", data)
    check(offsets[0] == (count+1)*4 and offsets[-1] == len(data) and
          sorted(set(offsets)) == list(offsets), "resource chunk table")
    return b"".join(decode(data[a:b], min(65536, length - j*65536))
                    for j, (a, b) in enumerate(zip(offsets, offsets[1:])))


def verify_hashes(data, segments):
    cursor = 0
    for start, count, digest in segments:
        check(start == cursor and 1 <= count <= 4 and start < len(data), "logical segment coverage")
        cursor += count*B
        check(sha256(data[start:cursor].ljust(count*B, b"\0")).digest() == digest, "App data hash")
    check(len(data) <= cursor < len(data)+B, "incomplete final segment")
    return cursor//B


def stored(extents, block):
    seen, streams = set(), defaultdict(bytearray)
    for (stream, start), (size, addr) in extents.items():
        check(0 < size <= 32 << 20 and size % B == 0 and start == len(streams[stream]) and addr,
              "unexpected file extent")
        for i in range(addr, addr + size//B):
            check(i not in seen, "App extent overlap")
            seen.add(i)
            streams[stream].extend(block(i))
    check(len(seen) == 10204 and len(streams) == 2134, "App physical data coverage")
    return streams


def inode_length(inode):
    # These plain streams have two xfields, a name followed by a dstream.
    n, size, name, attr, count, kind, flags, data = read("<HHBBHBBH", inode, 92)
    check((n, name, attr, kind, flags, data) == (2, 4, 2, 8, 32, 40) and
          size == ((count+7)//8)*8 + data and len(inode) == 104+size, "dstream layout")
    return read("<QQ", inode, len(inode)-40)


def paths(directories, inodes):
    result, visited = {}, set()

    def walk(i, path):
        check(i not in visited and path.count("/") <= 32, "directory cycle or depth")
        visited.add(i)
        for name, child in directories[i]:
            full = path + "/" + name
            check(child in inodes and full not in result, "directory entry ambiguity")
            result[full] = child
            if stat.S_ISDIR(read("<H", inodes[child], 80)[0]):
                walk(child, full)

    walk(2, "")
    check(len(result) == 3209 and set(inodes) - set(result.values()) == {2, 3}, "App reachable files")
    return result


def verify(rows, extents, block, source=ZBM):
    inodes, forks, sizes, content = {}, {}, {}, {}
    directories, hashes = defaultdict(list), defaultdict(list)
    for key, val in rows:
        raw, = read("<Q", key)
        oid, typ = raw & ((1 << 60)-1), raw >> 60
        if typ == 3:
            check(oid not in inodes and read("<Q", val, 8) == (oid,) and
                  read("<II", val, 72) == (0, 0), "App inode")
            inodes[oid] = val
        elif typ == 9:
            name = key[12:-1].decode()
            check((read("<I", key, 8)[0] & 1023) == len(key)-12 and not key[-1] and
                  name not in ("", ".", "..") and "/" not in name and "\0" not in name, "App path")
            directories[oid].append((name, read("<Q", val)[0]))
        elif typ == 13:
            pos, = read("<Q", key, 8)
            count, size = read("<HB", val)
            check(len(key) == 16 and len(val) == 35 and pos >> 56 == 1 and size == 32, "data hash type")
            hashes[oid].append((pos & ((1 << 56)-1), count, val[3:]))
        elif typ == 4:
            name = key[10:]
            flags, size = read("<HH", val)
            check(len(name) == read("<H", key, 8)[0] and len(val) == size+4, "xattr size")
            if name == b"com.apple.ResourceFork\0":
                check((flags, size) == (1, 48) and oid not in forks, "resource fork")
                forks[oid] = read("<QQQ", val, 4)
            elif name == b"com.apple.decmpfs\0":
                magic, method, length = read("<4sIQ", val, 4)
                check(magic == b"fpmc" and flags == 2 and oid not in sizes and oid not in content,
                      "App decmpfs header")
                if method == 9:
                    content[oid] = decode_inline(val[4:], length)
                else:
                    check(method == 14 and size == 16, "App decmpfs method")
                    sizes[oid] = length
            else:
                check(name == b"com.apple.rootless\0" and (flags, size) == (2, 0), "unexpected App xattr")
        else:
            check(typ in (5, 6, 12), "unexpected App file record")

    check(sizes.keys() == forks.keys() and (len(inodes), len(forks), len(content)) == (3102, 1372, 377),
          "App data sources")
    for oid, value in content.items():
        check(read("<Q", inodes[oid], 84) == (len(value),), "inline size")
    compressed = {stream: (i, size, alloc) for i, (stream, size, alloc) in forks.items()}
    streams = stored(extents, block)
    check(len(compressed) == len(forks) and compressed.keys() <= streams.keys() == hashes.keys(),
          "App hash-to-extent stream mapping")
    padded = 0
    with decoder(source) as decode:
        for stream, buf in streams.items():
            if stream in compressed:
                i, size, alloc = compressed[stream]
                check(read("<Q", inodes[i], 84) == (sizes[i],), "compressed size")
            else:
                i = stream
                size, alloc = inode_length(inodes[i])
            check(i not in content and 0 < size <= alloc == len(buf) and not any(buf[size:]),
                  "stored data size or padding")
            data = bytes(buf[:size])
            if stream in compressed:
                data = expand(data, sizes[i], decode)
            padded += verify_hashes(data, hashes[stream])
            content[i] = data

    names = paths(directories, inodes)
    files = {p: content[i] for p, i in names.items() if i in content}
    binaries = {p for p, i in names.items() if read("<H", inodes[i], 80)[0] == 0o100755}
    count = sum(len(h) for h in hashes.values())
    check((count, padded, len(content), len(binaries)) == (4824, 13289, 2511, 30) and
          binaries == {p for p, data in files.items() if data[:4] == b"\xca\xfe\xba\xbe"},
          "App file coverage")
    return files, binaries, dict(inodes=len(inodes), files=len(content), inline_type9=377, type14=len(forks),
                                 type14_bytes=sum(sizes.values()), data_hashes=count, logical_blocks=padded)
