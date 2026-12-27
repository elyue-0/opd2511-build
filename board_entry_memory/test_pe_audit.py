"""Host-only PE regression. A linked data fixture has a trap as its sole
instruction. Neither it nor an optional supplied EDK2 image is executed."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from board_entry_memory import pe_audit as p
from board_entry_memory.check import KERNEL, KERNEL_SHA, WORK
from board_entry_memory.generate import generate


def fixture(kernel, digest):
    out = Path(tempfile.mkdtemp(dir=WORK, prefix="entry-memory-pe-"))
    print(f"private fixture {out}",flush=True)
    os.environ["TMPDIR"] = str(out)
    generate(kernel,digest,out)
    (out/"table.c").write_text(
        "#define STATIC __attribute__((used)) static\n#define CONST const\n"
        "typedef unsigned char UINT8;\ntypedef unsigned long long UINT64;\n"
        '#include "PayloadOffsets.h"\n'
        '__asm__(".text\\n.globl OnlyData\\nOnlyData:\\nbrk #0\\n");\n')
    for src in ("table.c","PayloadData.S"):
        subprocess.run(["clang-22","--target=aarch64-unknown-windows-msvc","-c",src,"-o",src+".obj"],
                       cwd=out,check=True)
    subprocess.run(["lld-link-22","/dll","/entry:OnlyData","/subsystem:efi_application","/base:0",
                    "/nodefaultlib","/machine:arm64","/dynamicbase","/nxcompat","/timestamp:0",
                    "/out:fixture.pe","table.c.obj","PayloadData.S.obj"],cwd=out,check=True)
    return (out/"fixture.pe").read_bytes()


def controls(data, ref, *, synthetic=False, digest=None):
    result = p.audit_image(data,ref,pe_sha256=digest,require_log=ref.diagnostic)
    src = result["source"]
    table = result["table"]
    pe = struct.unpack_from("<I",data,60)[0]
    op = pe+24
    count = struct.unpack_from("<H",data,pe+6)[0]
    section = {data[i:i+8].rstrip(b"\0").decode():i for i in range(op+240,op+240+count*40,40)}
    text,ro = section[".text"],section[".rdata"]
    cases = 0

    def rejected(changed, expected=None, **kwargs):
        nonlocal cases
        # Even with the outer hash recomputed the contents must fail.
        kwargs.setdefault("pe_sha256",p.sha(changed))
        try:
            p.audit_image(changed,ref,**kwargs)
        except ValueError as exc:
            if expected and expected not in str(exc):
                raise
            cases += 1
        else:
            raise AssertionError(f"unexpected pass for {expected}")

    def mutate(at, value, fmt="<I", reason=None):
        changed = bytearray(data)
        struct.pack_into(fmt,changed,at,value)
        rejected(changed,reason)

    rejected(data,"PE SHA-256",pe_sha256="0"*64)
    if not ref.diagnostic:
        rejected(data,"terminal logger",require_log=True)
    mutate(pe+4,0x8664,"<H","AArch64")
    mutate(op+68,11,"<H","EFI application")
    mutate(op+70,0,"<H","NX compatibility")
    mutate(op+16,src["rva"],reason="RVA outside")
    mutate(op+16,result["entry_rva"]+1,reason="entry")
    mutate(op+56,result["image_bytes"]+4096,reason="SizeOfImage")
    mutate(op+112+8,src["rva"],reason="directory")
    mutate(op+112+40,src["rva"],reason="directory")
    mutate(text+36,0xe0000020,reason="permissions")
    for bits in (0x60000040,0xc0000040,0x40000020,0x42000040):
        mutate(ro+36,bits,reason="permissions")
    mutate(ro+12,struct.unpack_from("<I",data,text+12)[0],reason="virtual section")
    mutate(ro+20,struct.unpack_from("<I",data,text+20)[0],reason="raw section")
    mutate(ro+8,src["rva_end"]-struct.unpack_from("<I",data,ro+12)[0]-1)
    rejected(data[:-1])
    rejected(data+bytes(512),"overlay")
    for row in result["segments"]:
        if row["file_bytes"]:
            where = src["raw"]+row["source_rva"]-src["rva"]+row["file_bytes"]-1
            mutate(where,data[where]^1,"<B","embedded bytes")
    for i in range(5):
        off = table["raw"]+8*i
        mutate(off,data[off]^1,"<B","segment table")

    if synthetic:
        # Preserve valid mapping geometry while duplicating a source, a complete
        # segment or the metadata table within the last read-only section.
        vs,va,size,raw = struct.unpack_from("<IIII",data,ro+8)
        p.need(raw+size==len(data) and vs<=size, "fixture layout")
        for fragment,reason in ((ref.original,"kernel marker"),(ref.table,"segment table"),
                                (ref.original[ref.segments[1][4]:sum(ref.segments[1][4:])],"duplicate segment")):
            enlarged = size+len(fragment)
            padded = p.align(enlarged,512)
            changed = bytearray(data)
            changed.extend(fragment)
            changed.extend(bytes(padded-enlarged))
            struct.pack_into("<I",changed,ro+8,enlarged)
            struct.pack_into("<I",changed,ro+16,padded)
            struct.pack_into("<I",changed,op+56,p.align(va+enlarged,4096))
            rejected(changed,reason)
    print(f"PASS static PE only, {cases} rejected inputs, {result['pe_sha256']}")


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel",type=Path)
    ap.add_argument("--sha256")
    ap.add_argument("--pe",type=Path)
    ap.add_argument("--pe-sha256")
    args = ap.parse_args()
    if bool(args.kernel)!=bool(args.sha256) or bool(args.pe)!=bool(args.pe_sha256):
        ap.error("each supplied path requires its digest")
    kernel,digest = args.kernel or KERNEL,args.sha256 or KERNEL_SHA
    ref = p.reference(kernel,digest)
    if args.pe:
        controls(args.pe.read_bytes(),ref,digest=args.pe_sha256)
    else:
        controls(fixture(kernel,digest),ref,synthetic=True)
