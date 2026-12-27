"""Generate the immutable source segments and layout for a pre-MMU XNU probe.

The generated .S uses absolute .incbin names. Regenerate in a fresh application
directory for each build. The ABI and strict Mach-O audit are not optional.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from board_entry_memory.check import (
    ALIGN, ARGS_BYTES, BOOT_TABLES, KERNEL_SHA, LINK, WORK, inspect_kernel, layout, need, sealed,
)

ABI = WORK.parent/"darwin-validation-v1/upstream/DarwinBootPkg/Driver/BootArgs.h"
ABI_HASH = "1d6b172a306bf5d3fc409d22bd7e674d166e5fde92652c4135de5c79f3eddd16"


def fnv64(data):
    """Fast drift check at runtime, not a substitute for the pinned SHA-256."""
    h = 0xcbf29ce484222325
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return h


def generate(kernel, sha256, out):
    need(kernel.is_file() and re.fullmatch("[0-9a-f]{64}", sha256), "kernel or digest")
    info = inspect_kernel(kernel, sha256)
    src = sealed(kernel, sha256)
    cfg = layout(info, 0)
    need(cfg["boot_args_offset"] < 64 << 20, "boot_args outside cold logger range")
    log = {}
    if sha256 != KERNEL_SHA:
        from m1.diagnostic import verify
        from m1.kernel_audit import audit_kernel
        diagnostic = verify(kernel, audit_kernel(kernel, require_standalone=True))
        labels = diagnostic["offsets"]
        need(diagnostic["file_sha256"] == sha256 and
             labels["_bootstrap_pagetables"] == info["offsets"]["_bootstrap_pagetables"],
             "entry logger or table mismatch")
        log = dict(LOG_OFF=labels["_opd_bootstrap_log"], LOG_PARK_OFF=labels["_opd_bootstrap_park"],
                   LOG_REJECT_OFF=labels["_opd_bootstrap_reject"])
    need(not out.is_symlink(), "symlink application directory")
    out = out.resolve()
    blob = out/"PayloadSource.bin"
    need(re.fullmatch("[A-Za-z0-9_./-]+", str(blob)), "unsafe .incbin path")
    files = {"BootArgs.h": sealed(ABI, ABI_HASH), "Payload.h": (HERE/"Payload.h").read_bytes(),
             blob.name: src}
    asm = ['#ifdef _WIN32', '.section .rdata,"dr"', '#else', '.section .rodata,"a"', '#endif',
           '.balign 16', '.globl OpdPayloadSource', 'OpdPayloadSource:']
    rows = []
    cursor = packed = 0
    for seg in sorted(info["segment_copy"].values(), key=lambda r: r["offset"]):
        off, start, count = seg["offset"], seg["source"], seg["copy"]
        size = count + seg["zero"]
        need(cursor <= off and size > 0 and start + count <= len(src), "invalid segment")
        if count:
            asm.append(f'.incbin "{blob}", {start}, {count}')
        h = fnv64(memoryview(src)[start:start+count])
        row = (off, size, packed, count, h)
        rows.append("  {" + ", ".join(f"0x{i:x}ULL" for i in row) + "},")
        cursor = off + size
        packed += count
    need(0 < len(rows) <= 64 and cursor == info["vm_span"] and 0 < packed <= cursor, "segment end")
    asm.extend(['.globl OpdPayloadSourceEnd', 'OpdPayloadSourceEnd:',
                '#ifdef __ELF__', '.section .note.GNU-stack,"",%progbits', '#endif'])
    offsets = info["offsets"]
    defs = dict(LINK_BASE=LINK, VM_SPAN=cursor, SOURCE_BYTES=packed, SEGMENT_COUNT=len(rows),
                ENTRY_OFF=offsets["__start"], FIRST_CPU_OFF=offsets["_start_first_cpu"],
                TABLE_OFF=offsets["_bootstrap_pagetables"], TABLE_BYTES=BOOT_TABLES,
                ARGS_OFF=cfg["boot_args_offset"], DIAG_OFF=cfg["boot_args_offset"]+ARGS_BYTES,
                DIAG_CAP=ALIGN-ARGS_BYTES, TOP_OFF=cfg["top_offset"], PRE_MMU_LOG=int(bool(log)), **log)
    header = ["#ifndef OPD_PAYLOAD_OFFSETS_H", "#define OPD_PAYLOAD_OFFSETS_H",
              f'#define OPD_KERNEL_SHA256 "{sha256}"']
    header.extend(f"#define OPD_{name} 0x{value:x}ULL" for name, value in defs.items())
    header.extend(["extern CONST UINT8 OpdPayloadSource[];",
                   "extern CONST UINT8 OpdPayloadSourceEnd[];",
                   "typedef struct { UINT64 Offset, Size, Packed, Copy, Hash; } OPD_PAYLOAD_SEGMENT;",
                   "STATIC CONST OPD_PAYLOAD_SEGMENT OpdPayloadSegments[] = {", *rows, "};", "#endif"])
    files["PayloadData.S"] = ("\n".join(asm)+"\n").encode()
    files["PayloadOffsets.h"] = ("\n".join(header)+"\n").encode()
    out.mkdir(mode=0o700, exist_ok=True)
    need(all(not os.path.lexists(out/name) for name in files), "refuse to replace generated files")
    for name, data in files.items():
        with (out/name).open("xb") as f:
            os.fchmod(f.fileno(), 0o400)
            f.write(data)
    return {"kernel_sha256": sha256, "boot_args_sha256": ABI_HASH, "offsets": defs,
            "abi": "pre-MMU probe only; ADT/Video absent", "files": list(files)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.kernel, args.sha256, args.out), indent=2))
