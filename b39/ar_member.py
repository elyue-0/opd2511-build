#!/usr/bin/env python3
"""Validate the exact object payload inside a regular BSD/Darwin archive.

Darwin archive writers may include a trailing newline pad of 0..7 bytes in the
member size. Such padding is admitted only after checking the whole original
payload, the actual archive header and both alignment boundaries.
"""
import hashlib

TOC = {"__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED"}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read_archive(data):
    need(data.startswith(b"!<arch>\n"), "not a regular archive")
    pos = 8
    out = {}
    while pos < len(data):
        need(pos + 60 <= len(data), "truncated archive header")
        hdr = data[pos:pos+60]
        need(hdr[58:60] == b"`\n", "invalid archive member header")
        size_text = hdr[48:58].strip()
        need(size_text.isdigit(), "invalid archive member size")
        size = int(size_text)
        start = pos + 60
        end = start + size
        need(end <= len(data), "truncated archive member")
        field = hdr[:16].rstrip(b" ")
        extended = field.startswith(b"#1/")
        if extended:
            nfield = field[3:]
            need(nfield.isdigit(), "malformed BSD name")
            n = int(nfield)
            need(0 < n <= size, "BSD name outside member")
            name_bytes = data[start:start+n].rstrip(b"\0")
            need(b"\0" not in name_bytes, "embedded NUL in name")
            start += n
        else:
            name_bytes = field.removesuffix(b"/")
        name = name_bytes.decode("ascii")
        need(name and "/" not in name and name not in (".",".."), "unsupported archive name")
        need(name not in out, "duplicate member: "+name)
        out[name] = {"start":start,"end":end,"extended":extended,"payload":data[start:end]}
        if size & 1:
            need(end < len(data) and data[end:end+1] == b"\n", "bad external ar pad")
        pos = end + (size & 1)
    need(pos == len(data), "archive extent mismatch")
    return out

def verify_member(entry, original, extracted):
    payload = entry["payload"]
    # Always verify independently of external ar's printing behavior.
    need(payload[:len(original)] == original and len(payload) >= len(original),
         "object bytes changed or truncated")
    suffix = payload[len(original):]
    if suffix:
        count = (-len(original)) % 8
        need(entry["extended"] and entry["start"] % 8 == 0 and entry["end"] % 8 == 0,
             "non-Darwin geometry for internal member padding")
        need(0 < count <= 7 and suffix == b"\n" * count,
             "invalid internal member padding")
    need(extracted == payload or extracted == original, "ar -p differs from archive payload")
    return {"object_bytes":len(original),"archive_payload_bytes":len(payload),
            "ar_print_bytes":len(extracted),"padding_bytes":len(suffix),
            "object_sha256":sha(original),"archive_payload_sha256":sha(payload),
            "ar_print_sha256":sha(extracted),"object_content_identical":True}

def selftest():
    def member(name, raw, darwin=True, tail=None):
        enc = name.encode()
        # First member: global header + fixed ar header + variable BSD name.
        prefix_len = 8 + 60
        namelen = len(enc) + ((-prefix_len-len(enc)) % 8)
        p = enc + b"\0" * (namelen-len(enc))
        pad = b"\n"*((-len(raw)) % 8) if darwin else b""
        if tail is not None:
            pad = tail
        content = p+raw+pad
        hdr = (("#1/"+str(namelen)).ljust(16)+"0".ljust(12)+"0".ljust(6)
               +"0".ljust(6)+"100644".ljust(8)+str(len(content)).ljust(10)+"`\n").encode()
        return b"!<arch>\n"+hdr+content+(b"\n" if len(content)&1 else b"")
    name="IOBlockStorageDevice.late.o"
    n=0
    for k in range(8):
        raw=b"machine-object" + bytes(range(k))
        entry=read_archive(member(name,raw))[name]
        res=verify_member(entry,raw,entry["payload"])
        need(res["padding_bytes"] == (-len(raw))%8,"padding count assertion")
        verify_member(entry,raw,raw)
        n+=2
    raw=b"123456789"
    entry=read_archive(member(name,raw,False))[name]
    verify_member(entry,raw,raw);n+=1
    def rejects(fn):
        nonlocal n
        try:
            fn()
        except ValueError:
            n+=1
        else:
            raise AssertionError("bad archive accepted")
    entry=read_archive(member(name,raw))[name]
    rejects(lambda:verify_member(entry,b"X"+raw[1:],entry["payload"]))
    rejects(lambda:verify_member(entry,raw,b"X"+entry["payload"][1:]))
    rejects(lambda:verify_member(read_archive(member(name,raw,tail=b"\0"*7))[name],raw,raw))
    rejects(lambda:verify_member(read_archive(member(name,raw,tail=b"\n"*15))[name],raw,raw))
    rejects(lambda:verify_member(read_archive(member(name,raw[:-1]))[name],raw,raw))
    rejects(lambda:read_archive(member(name,raw)[:-1]))
    rejects(lambda:read_archive(member(name,raw)+member(name,raw)[8:]))
    rejects(lambda:read_archive(b"!<thin>\n"))
    print("B39_AR_MEMBER_SELFTEST_PASS",n,flush=True)

if __name__=="__main__":
    selftest()
