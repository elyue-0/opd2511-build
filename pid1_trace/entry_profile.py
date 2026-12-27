"""Identify the two observed Mach-O slices and the instruction expected at EL0.

Host-side geometry and hashes only. The root_path and restore_code checks
remain responsible for original signature and cache inventory evidence.
"""
from hashlib import sha256
import json
import struct
from .el0 import MOV, N, require
from offline.root_contract import restore_code

LAUNCHD = "/sbin/launchd"
DYLD = "/usr/lib/dyld"
DIRECTORY = {
    LAUNCHD: "b779f3aea3d6d43ec86b6df216b576a0af4d8f8cd831b9aae4262863e4e75a63",
    DYLD: "0872bbfc10249ad410de15e00485f8aa08aecedf7e0597bf76561cbe852b7e09",
}
CDHASH = {p: full[:40] for p, full in DIRECTORY.items()}
SIGNATURE = {LAUNCHD: (0x98480, 0x5d50), DYLD: (0x167270, 0x52c0)}
ENTRY = {
    LAUNCHD: (0x16a90, "512b7a8a2972ed27c0fcb9cf6e06873bec4d54c1db91d0f43357c26b15f8fced"),
    DYLD: (0x4bf0, "4fe8cc416b1c80363bc74f87bab051395f70d5e1caee86f2d755f552b0a0486e"),
}


def identify(blob, path):
    """Only the exact pinned FAT binaries, first arm64e subtype and RX __TEXT."""
    _, kind, _, expected = restore_code.FILES[path]
    require(sha256(blob).hexdigest() == expected, "unexpected recovery file")
    magic, count, cpu, subtype, start, length, align = struct.unpack_from(">7I", blob)
    require((magic, count, cpu, subtype, align) == (0xcafebabe, 2, 0x100000c, 0x80000002, 14)
            and start == 1 << align and start + length <= len(blob), "fat slice")
    data = blob[start:start+length]
    magic, arch, abi, ft, ncmds, size, _, _ = struct.unpack_from("<8I", data)
    require((magic, arch, abi, ft) == (0xfeedfacf, cpu, subtype, kind)
            and 32 + size <= len(data), "Mach-O")
    pos = 32
    text, loads, entries, signatures = [], [], [], []
    for _ in range(ncmds):
        cmd, n = struct.unpack_from("<2I", data, pos)
        require(n >= 8 and n % 8 == 0 and pos + n <= 32 + size, "command extent")
        if cmd == 0x19:
            name, vm, memsz, off, filesz, maximum, initial = struct.unpack_from("<16s4Q2I", data, pos+8)
            if name.rstrip(b"\0") == b"__TEXT":
                require(off == 0 and 0 < memsz == filesz <= len(data)
                        and maximum == initial == 5, "text mapping")
                text.append((vm, memsz))
        elif cmd == 0xe:
            require(struct.unpack_from("<I", data, pos+8)[0] == 12, "dylinker offset")
            loads.append(data[pos+12:pos+n].rstrip(b"\0").decode("ascii"))
        elif cmd == 5:
            require(path == DYLD and n == 16 + 68 * 4 and
                    struct.unpack_from("<II", data, pos+8) == (6, 68), "ARM_THREAD_STATE64")
            entries.append(struct.unpack_from("<Q", data, pos+16+32*8)[0])
        elif cmd == 0x80000028:
            require(path == LAUNCHD and n == 24, "LC_MAIN")
            entries.append(struct.unpack_from("<Q", data, pos+8)[0])
        elif cmd == 0x1d:
            signatures.append(struct.unpack_from("<II", data, pos+8))
        pos += n

    (vm, memsz), = text
    (at, allocation), = signatures
    entry, = entries
    require(pos == 32 + size and loads == ([DYLD] if path == LAUNCHD else [])
            and vm == (0 if path == DYLD else 1 << 32) and pos <= entry <= memsz - N
            and memsz <= at and at + allocation == len(data), "image bounds or loader")
    total, = struct.unpack_from(">I", data, at+4)
    require(total <= allocation, "signature extent")
    cd = restore_code.signed_parts(data[at:at+total])[0]
    require(sha256(cd).hexdigest() == DIRECTORY[path] and (at, allocation) == SIGNATURE[path],
            "CodeDirectory or signature command identity")
    digest = sha256(data[entry:entry+N]).hexdigest()
    require((entry, digest) == ENTRY[path], "entry profile")
    if path == DYLD:
        require(struct.unpack_from("<I", data, entry)[0] == MOV, "first instruction")
    return dict(cpu_subtype=hex(subtype), file_sha256=expected, code_directory_sha256=sha256(cd).hexdigest(),
                signature_offset=at, signature_allocation=allocation,
                source="LC_MAIN" if path == LAUNCHD else "LC_UNIXTHREAD",
                text_vmaddr=hex(vm), unslid_pc=hex(vm + entry), first64_sha256=digest,
                dynamic_linker=loads[0] if loads else None)


def profile():
    from root_path.volume import open_tree
    with open_tree() as (tree, meta):
        files = {path: identify(tree.read(path, tree.find(path), binary=True), path) for path in CDHASH}
    return dict(scope="APFS and Mach-O metadata", volume_sha256=meta["sha256"], first_image=DYLD,
                guest_observed=False, boot_demonstrated=False, physical_handoff="HOLD", files=files)


if __name__ == "__main__":
    print(json.dumps(profile(), indent=2))
