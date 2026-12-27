"""Linux host regression; runs neither firmware nor XNU. All output is private."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from board_entry_memory import check as c
from board_entry_memory.generate import generate
from board_entry_memory.check import need, old


def reject(call, *args):
    try:
        call(*args)
    except ValueError:
        return
    raise AssertionError(f"accepted invalid input: {call.__name__}")


def geometry(meta, base):
    for length in (0, 4, 0x4000):
        cfg = c.layout(meta, length)
        k = base+c.PREFIX
        where = k+cfg["boot_args_offset"]
        args = bytearray(c.ARGS_BYTES)
        struct.pack_into("<HHI4Q", args, 0, 2, 2, 0, c.LINK, k, c.WINDOW, k+cfg["top_offset"])
        struct.pack_into("<QI", args, 0x60, cfg["adt_va"], length)
        struct.pack_into("<Q", args, 0x478, c.WINDOW)
        need(c.check_boot_args(meta, base, where, args, length) == cfg, "ABI")
        for offset in [0, 4, 8, 16, 24, 32, 0x60, 0x68, 0x478]+([] if length else [0x28, 0x6c]):
            args[offset] ^= 1
            reject(c.check_boot_args, meta, base, where, args, length)
            args[offset] ^= 1
        reject(c.check_boot_args, meta, base, where+16, args, length)
        reject(c.check_boot_args, meta, base+4096, where, args, length)
    for n in (-4, 1, c.WINDOW, 1<<32):
        reject(c.layout, meta, n)
    reject(c.bootstrap_pages, c.LIMIT-c.WINDOW)
    reject(c.bootstrap_pages, base+1)


def windows(host):
    _, ram, _ = old.historical(c.ARCHIVE)
    deny = old.read(old.B28/"evidence/reservation-adjudication.json", old.RANGES)["augmented_deny_metadata"]
    allowed = old.exclude(ram, [(int(x["start"],16), int(x["end_exclusive"],16)) for x in deny])
    feed, expected, groups = [], [], []
    for table in c.maps(c.ARCHIVE)[1].values():
        rows = old.decode(table)
        starts = c.eligible(rows, allowed)
        groups.append(starts)
        first = min(starts)
        for order, reserved in ((rows, []), (rows[::-1], []), (rows, [(first, first+1)]),
                                (rows, [(first+c.SPAN-1, first+c.SPAN)]), (rows, [(0, c.LIMIT)])):
            feed.append(f"{len(order)} {len(reserved)}")
            feed.extend(f"{k} {a} {v} {(b-a)//c.PAGE} {attr}" for a,b,k,v,attr in order)
            feed.extend(f"{a} {b}" for a,b in reserved)
            base = min(c.eligible(order, allowed, reserved=reserved), default=0)
            triple = (base,base+c.PREFIX,base+c.SPAN) if base else (0,0,0)
            expected.append((int(table["fnv64"],16) if order is rows else None, triple))
    result = subprocess.run([host], input="\n".join(feed)+"\n", text=True, check=True,
                            stdout=subprocess.PIPE).stdout.splitlines()
    for (digest, triple), line in zip(expected, result, strict=True):
        actual, *picked = map(int, line.split())
        need((digest is None or actual == digest) and tuple(picked) == triple, "native selector mismatch")
    shared = set.intersection(*groups)
    need(len(shared)==5964 and all(x+c.SPAN>1<<32 for x in shared), "historical screening drift")
    return min(shared), len(result)


def source_check(work, app, info, kernel):
    """Read the AArch64 COFF section independently, including permissions."""
    obj = work/"data.obj"
    subprocess.run(["clang-22","--target=aarch64-unknown-windows-msvc","-c",app/"PayloadData.S",
                    "-o",obj], check=True)
    data = obj.read_bytes()
    machine, count, _, _, _, optional, _ = struct.unpack_from("<HHIIIHH", data)
    need(machine==0xaa64 and not optional, "AArch64 COFF")
    sections = [struct.unpack_from("<8s8xII12xI", data, 20+i*40) for i in range(count)]
    (_, n, off, flags), = [row for row in sections if row[0].rstrip(b"\0")==b".rdata"]
    need(flags&0xe0000000==0x40000000 and off+n<=len(data), "COFF source permissions or length")
    original = memoryview(c.sealed(kernel, info["sha256"]))
    pos = off
    for seg in sorted(info["segment_copy"].values(), key=lambda x:x["offset"]):
        a, b = seg["source"], seg["copy"]
        need(memoryview(data)[pos:pos+b]==original[a:a+b], "embedded bytes")
        pos += b
    need(pos==off+n, "extra embedded bytes")
    return n


def run(kernel, digest):
    work = Path(tempfile.mkdtemp(dir=c.WORK,prefix="entry-memory-"))
    print(f"host work directory {work}",flush=True)
    os.environ["TMPDIR"] = str(work)
    observed = c.evaluate(tree_bytes=0)
    (work/"geometry.json").write_text(json.dumps(observed,indent=2)+"\n")
    need(observed["geometry"]["bootstrap_root_and_l2_pages"]==[4,5] and
         not observed["allocation_authorized"] and not observed["boot_demonstrated"], "scope")
    # Use only files of the d68e303d policy already bound by third_observation().
    sources = old.read(c.THIRD/"review.json")["sources"]
    for src, sha in sources.items():
        if src.startswith("Opd2511B22Pkg/Library/"):
            (work/Path(src).name).write_bytes(c.sealed(c.THIRD/src,sha))
    (work/"Uefi.h").write_bytes(c.sealed(c.THIRD/"host-tests/Uefi.h",
        "2948bb15ed223a690ad85c6c0bc8c39339cf4e85e46a25cb3d058fd033d13889"))
    (work/"Base.h").write_text("#include <Uefi.h>\ntypedef uint16_t UINT16;\n"
                               "#define STATIC_ASSERT _Static_assert\n#define OFFSET_OF offsetof\n")
    cc = ["gcc","-std=c11","-Wall","-Wextra","-Werror","-fshort-wchar","-no-pie","-O1","-g",
          "-fsanitize=address,undefined","-fno-sanitize-recover=all","-I",work,"-I",HERE]
    subprocess.run([*cc,HERE/"host.c","-o",work/"host"],check=True)
    base, cases = windows(work/"host")
    meta = c.inspect_kernel(kernel,digest)
    geometry(meta,base)
    reject(generate,kernel,"0"*64,work/"wrong-sha")
    invalid = work/"invalid-input"
    invalid.write_bytes(bytes(64))
    reject(generate,invalid,hashlib.sha256(bytes(64)).hexdigest(),work/"invalid")
    need(not (work/"invalid").exists() and not (work/"wrong-sha").exists(), "audit order")
    app = work/"app"
    report = generate(kernel,digest,app)
    size = source_check(work,app,meta,kernel)
    need(size==report["offsets"]["SOURCE_BYTES"], "source length")
    (work/"fake.S").write_text(".bss\n.globl OpdPayloadSource\nOpdPayloadSource:\n"
        f".zero {size}\n.globl OpdPayloadSourceEnd\nOpdPayloadSourceEnd:\n"
        '.section .note.GNU-stack,"",%progbits\n')
    for name, source, args in (("test-real",app/"PayloadData.S",[kernel]),("test-fake",work/"fake.S",[])):
        subprocess.run([*cc,"-I",app,HERE/"test_payload.c",source,"-o",work/name],check=True)
        subprocess.run([work/name,*args],check=True)
    print(f"PASS host only, {cases} map cases, AArch64 read-only COFF {size} bytes, {digest}")


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", type=Path)
    ap.add_argument("--sha256")
    args = ap.parse_args()
    if bool(args.kernel)!=bool(args.sha256):
        ap.error("use both --kernel and --sha256")
    run(args.kernel or c.KERNEL,args.sha256 or c.KERNEL_SHA)
