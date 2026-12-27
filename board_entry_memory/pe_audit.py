"""Offline audit of one CLANGPDB AArch64 EFI image against a pinned standalone.

No map, generated headers, symbol sidecars, PE loader, or guest execution.
The result concerns static bytes and section flags only. It cannot validate
runtime mappings, ownership, control flow, EFI behavior, or physical boot.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from board_entry_memory.check import KERNEL_SHA
from m1.kernel_audit import audit_kernel


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(n, step):
    return (n+step-1) & -step


@dataclass(frozen=True)
class Reference:
    original: bytes
    digest: str
    segments: tuple
    table: bytes
    diagnostic: bool


def reference(kernel, digest):
    """Re-read LC_SEGMENT_64 independently of the loader's extraction code."""
    meta = audit_kernel(kernel, require_standalone=True)
    original = Path(kernel).read_bytes()
    need(meta["sha256"]==digest==sha(original) and meta["undefined"]==0, "kernel SHA-256 or link")
    diagnostic = digest!=KERNEL_SHA
    if diagnostic:
        from m1.diagnostic import verify
        need(verify(Path(kernel), meta)["file_sha256"]==digest, "cold logger identity")
    pos = 32
    commands = []
    for _ in range(struct.unpack_from("<I", original, 16)[0]):
        cmd, n = struct.unpack_from("<II", original, pos)
        if cmd==0x19:
            name, va, size, raw, count = struct.unpack_from("<16s4Q", original, pos+8)
            if size:
                commands.append((va, size, raw, count, name.rstrip(b"\0").decode("ascii")))
        pos += n
    need(len(commands)==meta["segments"]==len({row[-1] for row in commands}), "Mach-O segments")
    cursor = 0
    for a,b in sorted((raw,raw+count) for _,_,raw,count,_ in commands if count):
        need(a==cursor, "unrepresented or overlapping original file bytes")
        cursor = b
    need(cursor==len(original), "original file tail")
    base = int(meta["image_base"],16)
    expected = bytearray()
    rows = []
    packed = 0
    for va, size, raw, count, name in sorted(commands):
        src = memoryview(original)[raw:raw+count]
        h = 14695981039346656037
        for v in src:
            h = (h ^ v) * 1099511628211 & ((1<<64)-1)
        expected.extend(struct.pack("<5Q", va-base, size, packed, count, h))
        rows.append((name, va-base, size, packed, raw, count))
        packed += count
    need(rows[0][0]=="__TEXT" and rows[0][4]==0 and rows[0][5]>=4096, "Mach-O source marker")
    return Reference(original,digest,tuple(rows),bytes(expected),diagnostic)


@dataclass(frozen=True)
class Section:
    rva: int
    virtual: int
    raw: int
    size: int

    def address(self, start, n):
        delta = start-self.raw
        need(delta>=0 and delta+n<=min(self.virtual,self.size), "outside mapped read-only data")
        return self.rva+delta

    def offset(self, rva, n):
        delta = rva-self.rva
        need(delta>=0 and delta+n<=min(self.virtual,self.size), "RVA outside initialized section")
        return self.raw+delta


def parse(data):
    """Fail closed on anything outside the local, unsigned PE32+ profile."""
    need(len(data)>=64 and data[:2]==b"MZ", "DOS header")
    pe = struct.unpack_from("<I", data, 60)[0]
    need(pe>=64 and pe%4==0 and pe+24<=len(data) and data[pe:pe+4]==b"PE\0\0", "PE header")
    arch,n,_,symbols,symcount,optional,flags = struct.unpack_from("<HHIIIHH", data, pe+4)
    need(arch==0xaa64 and flags&2 and not symbols and not symcount, "AArch64 executable")
    op = pe+24
    end = op+optional+40*n
    need(2<=n<=6 and optional==240 and end<=len(data), "section table")
    need(struct.unpack_from("<H",data,op)[0]==0x20b, "PE32+")
    entry = struct.unpack_from("<I",data,op+16)[0]
    page,block = struct.unpack_from("<II",data,op+32)
    image,headers = struct.unpack_from("<II",data,op+56)
    subsystem,dll = struct.unpack_from("<HH",data,op+68)
    need(subsystem==10 and dll&0x100, "EFI application with NX compatibility")
    need(page==4096 and block==512 and headers%block==0 and
         align(end,block)<=headers<=min(page,len(data)) and not any(data[end:headers]),
         "image alignment or headers")
    need(struct.unpack_from("<I",data,op+108)[0]==16, "directory count")
    allowed = {".text":0x60000020, ".rdata":0x40000040, ".data":0xc0000040,
               ".pdata":0x40000040, ".xdata":0x40000040, ".reloc":0x42000040}
    sections = {}
    raw_end = headers
    va_end = align(headers,page)
    for i in range(n):
        name,vs,va,size,raw,rel,lines,rc,lc,bits = struct.unpack_from("<8s6I2HI",data,op+optional+40*i)
        name = name.rstrip(b"\0").decode("ascii")
        need(name not in sections and allowed.get(name)==bits, "unexpected section or permissions: "+name)
        need(not (rel or lines or rc or lc), "COFF relocations or lines in final image")
        need(va==va_end and vs>0, "overlapping, unordered or unaligned virtual section")
        if size:
            need(raw==raw_end and size%block==0 and raw+size<=len(data) and size<=align(vs,block),
                 "overlapping, unmapped or truncated raw section")
            raw_end = raw+size
        else:
            need(not raw and name==".data", "invalid uninitialized section")
        sections[name] = Section(va,vs,raw,size)
        va_end = align(va+vs,page)
    need(raw_end==len(data) and va_end==image, "overlay or SizeOfImage")
    need(".text" in sections and ".rdata" in sections and entry%4==0, "entry or missing sections")
    sections[".text"].offset(entry,4)
    for i in range(16):
        va,size = struct.unpack_from("<II", data, op+112+8*i)
        if not va and not size:
            continue
        expected = {3:".pdata",5:".reloc"}.get(i)
        need(expected in sections and size>0, "unexpected data directory")
        at = sections[expected].offset(va,size)
        if i==5:
            # Never allow firmware base relocation writes into source or code.
            end = at+size
            visited = set()
            while at<end:
                need(at+8<=end, "truncated base relocation block")
                target,length = struct.unpack_from("<II", data, at)
                need(not target%page and 8<=length<=end-at and length%4==0, "base relocation block")
                for where in range(at+8,at+length,2):
                    word = struct.unpack_from("<H",data,where)[0]
                    if not word:
                        continue
                    dest = target+(word&4095)
                    need(word>>12==10 and dest%8==0 and dest not in visited and ".data" in sections,
                         "unexpected base relocation")
                    sections[".data"].offset(dest,8)
                    visited.add(dest)
                at += length
    return entry,image,sections[".rdata"]


def unique(data, pattern, name):
    pos = data.find(pattern)
    need(pos>=0 and data.find(pattern,pos+1)<0, "absent or duplicate "+name)
    return pos


def audit_image(data, ref, *, pe_sha256=None, require_log=False):
    need(ref.diagnostic or not require_log, "terminal logger required")
    entry,image_size,ro = parse(data)
    size = len(ref.original)
    start = unique(data, ref.original[:4096], "kernel marker")
    end = start+size
    source = ro.address(start,size)
    need(source%16==0, "unaligned embedded kernel")
    slot = unique(data,ref.table,"segment table")
    table = ro.address(slot,len(ref.table))
    need(table%8==0 and (slot+len(ref.table)<=start or end<=slot), "table alignment or alias")
    rows = []
    recovered = []
    view = memoryview(data)
    for name,off,vs,packed,raw,count in ref.segments:
        segment = view[start+packed:start+packed+count]
        need(segment==memoryview(ref.original)[raw:raw+count], "embedded bytes: "+name)
        if count:
            # No second complete segment outside the packed source, including
            # in PE headers or executable and writable initialized sections.
            need(data.find(segment,0,start)<0 and data.find(segment,end)<0, "duplicate segment: "+name)
            recovered.append((raw,segment))
        rows.append(dict(name=name,vm_offset=off,vm_bytes=vs,kernel_offset=raw,
                         source_rva=source+packed,file_bytes=count,sha256=sha(segment)))
    digest = hashlib.sha256()
    for _,seg in sorted(recovered):
        digest.update(seg)
    need(digest.hexdigest()==ref.digest, "reconstructed SHA-256")
    actual = sha(data)
    need(pe_sha256 is None or pe_sha256==actual, "PE SHA-256")
    return dict(status="AARCH64_EFI_EMBED_AUDIT_PASS",pe_sha256=actual,pe_bytes=len(data),
                image_bytes=image_size,entry_rva=entry,terminal_logger=ref.diagnostic,
                kernel_sha256=ref.digest,reconstructed_sha256=digest.hexdigest(),
                source=dict(raw=start,raw_end=end,rva=source,rva_end=source+size,bytes=size),
                table=dict(raw=slot,rva=table,bytes=len(ref.table)),segments=rows,
                scope="static byte identity and PE permissions only",physical_handoff="HOLD")


def audit(pe, kernel, sha256, *, pe_sha256=None, require_log=False):
    ref = reference(Path(kernel),sha256)
    return audit_image(Path(pe).read_bytes(),ref,pe_sha256=pe_sha256,require_log=require_log)


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pe",type=Path,required=True)
    ap.add_argument("--kernel",type=Path,required=True)
    ap.add_argument("--sha256",required=True,help="expected standalone SHA-256")
    ap.add_argument("--pe-sha256",help="also pin exact outer PE bytes")
    ap.add_argument("--require-log",action="store_true",help="reject plain M1")
    print(json.dumps(audit(**vars(ap.parse_args())),indent=2))
