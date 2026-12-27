"""Offline audit of an unstripped OPD2511 XNU link. No image is run or modified."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

# scripts/build-xnu-4k-baseline.sh, DarwinBoot.c:ParseKernelHeader and AllocateWindow
LINK = 0xFFFFFFF007004000
BLOCK = 2 << 20
WINDOW = 256 << 20
LIMIT = (1 << 64) - 1


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _cstring(data):
    return data.partition(b"\0")[0].decode("ascii")


def _boot_tcr(data, start, end):
    # osfmk/arm64/{asm.h:MOV64,start.s:common_start}. Decode the actual
    # four MOVK X1 halfwords and MSR TCR_EL1,X1 of this pinned branch.
    for pos in range(start + 16, min(end, start + 16384) - 3, 4):
        if struct.unpack_from("<I", data, pos)[0] != 0xD5182041:
            continue
        tcr = 0
        for i, half in enumerate((3, 2, 1, 0)):
            word = struct.unpack_from("<I", data, pos - 16 + 4*i)[0]
            require((word & 0xFFE0001F) == (0xF2800001 | (half << 21)), "unexpected boot MOV64")
            tcr |= ((word >> 5) & 0xFFFF) << (16 * half)
        require(((tcr >> 14) & 3, (tcr >> 30) & 3) == (0, 2), "TG0/TG1 are not both 4 KiB")
        require((tcr & 63, (tcr >> 16) & 63) == (25, 25), "expected 39-bit TTBR regions")
        return tcr, pos
    raise ValueError("boot TCR_EL1 write not located near _start_first_cpu")


def _threaded(data, section, locate):
    # Only structural traversal. No pointer signing and no image rebasing.
    # Mirrors osfmk/mach/dyld_kernel_fixups.h:rebase_threaded_starts.
    offset, size = section
    require(size >= 8 and size % 4 == 0, "thread start table size")
    header, = struct.unpack_from("<I", data, offset)
    require(header in (0, 1), "thread start header")
    stride = 8 if header else 4
    seen = set()
    heads = auth = 0
    for cursor in range(offset + 4, offset + size, 4):
        head, = struct.unpack_from("<I", data, cursor)
        if head == 0xFFFFFFFF:
            break
        heads += 1
        address = LINK + head
        while True:
            require(address % 4 == 0 and address not in seen, "duplicate or misaligned fixup")
            require(address - 4 not in seen and address + 4 not in seen, "overlapping fixup chains")
            seen.add(address)
            pos, _ = locate(address, 8)
            word, = struct.unpack_from("<Q", data, pos)
            require(not (word & (1 << 62)), "bind in standalone rebase chain")
            auth += word >> 63
            delta = ((word >> 51) & 0x7FF) * stride
            if not delta:
                break
            require(delta >= 8, "overlapping threaded pointers")
            address += delta
    require(heads > 0, "empty threaded fixups")
    return {"heads": heads, "pointers": len(seen), "authenticated": auth, "stride": stride}


def audit_kernel(path, *, require_standalone=False):
    data = Path(path).read_bytes()
    require(len(data) >= 32, "truncated Mach-O")
    magic, cpu, subtype, kind, count, size, flags, _ = struct.unpack_from("<8I", data)
    require((magic, cpu, subtype & 0xFFFFFF, kind) == (0xFEEDFACF, 0x100000C, 2, 2),
            "expected thin arm64e MH_EXECUTE")
    require(not flags & 0x80000000, "kernel is already a fileset member")
    end = 32 + size
    require(end <= len(data) and count <= size // 8, "load command bounds")
    pos = 32
    segments = []
    entry = deployment = symtab = chained = threaded = None
    for _ in range(count):
        require(pos + 8 <= end, "short load command")
        cmd, n = struct.unpack_from("<II", data, pos)
        require(n >= 8 and n % 8 == 0 and pos + n <= end, "load command size")
        if cmd == 0x19:
            require(n >= 72, "short segment")
            name, va, vs, off, fs, _, prot, ns, _ = struct.unpack_from("<16s4Q4I", data, pos + 8)
            name = _cstring(name)
            require(n == 72 + 80*ns and fs <= vs <= WINDOW and va + vs <= LIMIT, "segment bounds")
            require(off + fs <= len(data), "segment file bounds")
            if vs:
                require(len(segments) < 64, "DarwinBoot segment limit")
                segments.append((va, va + vs, off, fs, prot, name))
            for j in range(ns):
                sec, seg, addr, length, where = struct.unpack_from("<16s16sQQI", data, pos + 72 + j*80)
                if _cstring(sec) == "__thread_starts" and length:
                    require(name == _cstring(seg) == "__TEXT" and threaded is None, "thread starts placement")
                    require(va <= addr and addr + length <= va + fs and where == off + addr - va,
                            "thread starts outside file-backed __TEXT")
                    threaded = (where, length)
        elif cmd == 5:
            require(entry is None and n == 288 and struct.unpack_from("<II", data, pos + 8) == (6, 68),
                    "invalid LC_UNIXTHREAD")
            entry, = struct.unpack_from("<Q", data, pos + 272)
        elif cmd == 0x32:
            require(deployment is None and n >= 24, "invalid LC_BUILD_VERSION")
            deployment = struct.unpack_from("<II", data, pos + 8)
        elif cmd == 0x25:
            require(deployment is None and n == 16, "invalid LC_VERSION_MIN_IPHONEOS")
            deployment = (2, struct.unpack_from("<I", data, pos + 8)[0])
        elif cmd == 2:
            require(symtab is None and n == 24, "invalid LC_SYMTAB")
            symtab = struct.unpack_from("<4I", data, pos + 8)
        elif cmd == 0x80000034:
            require(chained is None and n == 16, "invalid LC_DYLD_CHAINED_FIXUPS")
            off, length = struct.unpack_from("<II", data, pos + 8)
            require(length >= 28 and off + length <= len(data), "chained fixups bounds")
            chained = length
        elif cmd in (0x80000028, 0xC, 0xE, 0x80000018, 0x8000001F, 0x80000023):
            raise ValueError("unexpected dynamic loader or LC_MAIN")
        pos += n
    require(pos == end and segments and entry is not None and entry % 4 == 0, "missing segment or entry")
    require(deployment == (2, 27 << 16), f"expected iOS 27.0 deployment, found {deployment!r}")
    segments.sort()
    base = segments[0][0]
    span = segments[-1][1] - base
    require(base % 4096 == 0 and base <= LIMIT - WINDOW and span <= WINDOW - BLOCK, "DarwinBoot span")
    for a, b in zip(segments, segments[1:]):
        require(a[1] <= b[0], "overlapping memory segments")
    require(any(a == LINK and o == 0 and f >= end and s == "__TEXT" for a, _, o, f, _, s in segments),
            "Mach header is not mapped at ARM64_LINK_ADDR")

    def locate(address, length, execute=False):
        for va, _, off, fs, prot, name in segments:
            if va <= address and address + length <= va + fs:
                require(not execute or prot & 4, "non-executable code in " + name)
                return off + address - va, off + fs
        raise ValueError(f"unbacked address {address:#x}")

    require(symtab is not None, "expected unstripped kernel symbols")
    syms, total, strings, strsize = symtab
    require(syms + total*16 <= len(data) and strings + strsize <= len(data), "symbol table bounds")
    wanted = {b"__start", b"_start_first_cpu", b"_arm_init"}
    found = {}
    undefined = set()
    for i in range(total):
        idx, typ, _, _, value = struct.unpack_from("<IBBHQ", data, syms + i*16)
        if typ & 0xE0:  # N_STAB
            continue
        require(idx < strsize, "symbol string offset")
        stop = data.find(b"\0", strings + idx, strings + strsize)
        require(stop != -1, "unterminated symbol")
        name = data[strings + idx:stop]
        if typ & 0x0E in (0, 0x0C):  # N_UNDF or N_PBUD
            undefined.add(name)
        if name in wanted and typ & 0x0E == 0x0E:
            require(name not in found, "duplicate startup symbol")
            found[name] = value
    require(not undefined, "undefined symbols: " + repr(sorted(undefined)[:10]))
    require(found.keys() == wanted and found[b"__start"] == entry, "startup symbols or PC mismatch")
    start = found[b"_start_first_cpu"]
    locate(found[b"_arm_init"], 4, True)
    pc = entry
    inst, = struct.unpack_from("<I", data, locate(pc, 4, True)[0])
    if inst == 0xD503245F:  # BTI c from ARM64_PROLOG
        pc += 4
        inst, = struct.unpack_from("<I", data, locate(pc, 4, True)[0])
    delta = ((inst & 0x3FFFFFF) ^ 0x2000000) - 0x2000000
    require(inst >> 26 == 5 and pc + delta*4 == start, "__start does not branch to _start_first_cpu")
    code, limit = locate(start, 4, True)
    tcr, where = _boot_tcr(data, code, limit)
    require(bool(threaded) != bool(chained), "absent or mixed fixup formats")
    summary = _threaded(data, threaded, locate) if threaded else None
    if require_standalone:
        require(summary is not None, "standalone kernel requires __TEXT,__thread_starts")
    return {"status": "STATIC_LINK_AUDIT_PASS", "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "cpu_subtype": hex(subtype), "deployment": "iOS 27.0", "symbols": total,
            "undefined": 0, "entry_va": hex(entry), "entry_offset": hex(entry - base),
            "first_cpu_va": hex(start), "arm_init_va": hex(found[b"_arm_init"]),
            "segments": len(segments), "image_base": hex(base), "vm_span": span,
            "required_pa_mod_2m": hex(base % BLOCK), "boot_tcr": hex(tcr),
            "tcr_write_va": hex(start + where - code), "tg0_bytes": 4096, "tg1_bytes": 4096,
            "lc_dyld_chained_fixups_bytes": chained, "threaded_starts": summary,
            "standalone_fixups": "STRUCTURE_PASS" if summary else "HOLD",
            "physical_handoff": "HOLD", "boot_demonstrated": False}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kernel", type=Path)
    cli.add_argument("--require-standalone", action="store_true")
    args = cli.parse_args()
    print(json.dumps(audit_kernel(args.kernel, require_standalone=args.require_standalone), sort_keys=True))
