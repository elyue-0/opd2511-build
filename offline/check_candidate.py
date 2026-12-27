#!/usr/bin/env python3
"""Read-only audit of the two-root OPD2511 MH_FILESET candidate and its pinned inputs.

Reads load commands, prelink metadata, fixup tables and source XNU split-segment
relocations. No kernel execution, signing, or image writes. Results describe
placement and data consistency, not admission to run or proof of signature validity.
"""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from check_security_kc import Mach, KC_SHA, MASK, ROOTS, check, closure, unique

KERNEL = "com.apple.kernel"
LINK = 0xfffffff007004000


def load_command(m, code):
    pos = m.base+32
    for _ in range(struct.unpack_from("<I", m.data, m.base+16)[0]):
        cmd, n = struct.unpack_from("<II", m.data, pos)
        if cmd == code:
            return pos+8
        pos += n
    raise ValueError(f"missing load command {code:#x}")


def metadata(m):
    return unique(m.plist("__PRELINK_INFO", "__info")["_PrelinkInfoDictionary"], "CFBundleIdentifier")


def spans(images):
    ranges = sorted((v, v+size, bid, name)
        for bid, m in images.items() for name, (v,size,_,_) in m.segments.items()
        if size and name != "__LINKEDIT")
    check(all(a[1] <= b[0] for a,b in zip(ranges, ranges[1:])), "overlapping member VM extents")
    starts = [r[0] for r in ranges]

    def lookup(va, width=1):
        index = bisect_right(starts, va)-1
        if index >= 0 and va+width <= ranges[index][1]:
            return ranges[index][2:]
        return None, None
    return ranges, lookup


def mapped(va, src, dst):
    for name,(base,size,_,_) in src.segments.items():
        if base <= va < base+size:
            new, room, _, _ = dst.segments[name]
            check(va-base < room, "moved address outside new segment")
            return new + va-base
    raise ValueError(f"address not in source at {va:#x}")


def chains(m, fmt, report):
    """Walk once per page by the data's own page size, as XNU dyld_kernel_fixups.h does."""
    d = m.data
    off, size = struct.unpack_from("<II", d, load_command(m,0x80000034))
    _, _, lo, length = m.segments["__LINKEDIT"]
    check(lo <= off < off+size <= lo+length, "fixup metadata bounds")
    ver, rel, imp, syms, cnt, _, symfmt = struct.unpack_from("<7I", d, off)
    check(ver == cnt == symfmt == 0 and 28 <= rel < size and imp <= size and syms <= size,
          "unexpected imports or unsupported header")
    start = off+rel
    nseg, = struct.unpack_from("<I", d, start)
    check(nseg == len(m.segments) and 4+4*nseg <= size-rel, "wrong fixup segment count")
    base = m.segments["__TEXT"][0]
    report.update(format=fmt, imports=cnt, heads=0, records=0, authenticated=0,
                  words_crossing_4k=0, words_crossing_chain_page=0, segments={})
    for j,(name,(va,sz,fo,fs)) in enumerate(m.segments.items()):
        index, = struct.unpack_from("<I", d, start+4+4*j)
        if index == 0:
            continue
        check(index >= 4+4*nseg and start+index+22 <= off+size, "bad start offset")
        pos = start+index
        length, ps, form, vo, limit, count = struct.unpack_from("<IHHQIH", d, pos)
        check(form == fmt and ps in (4096,16384) and va == base+vo and limit == 0
              and length >= 22+2*count and pos+length <= off+size
              and 0 < count <= (sz+ps-1)//ps and va%ps == 0, "fixup segment bounds " + name)
        detail = report["segments"][name] = dict(page_size=ps, page_count=count, heads=0, records=0)
        last_end = 0
        for i in range(count):
            x, = struct.unpack_from("<H", d, pos+22+2*i)
            if x == 0xffff:
                continue
            check(not x&0x8000, "multi-start pages unsupported by kernel")
            detail["heads"] += 1
            report["heads"] += 1
            while True:
                r = i*ps+x
                check(x < ps and x%4 == 0 and r >= last_end and r+8 <= fs,
                      "repeated, overlapping or unbacked slot in " + name)
                last_end = r+8
                word, = struct.unpack_from("<Q", d, fo+r)
                auth = word >> 63
                attrs = (word>>32) & 0x7ffff
                if fmt == 8:
                    check((word>>30)&3 == 0, "non-primary cache level")
                    check(auth or not attrs, "unexpected attrs on plain format 8 pointer")
                    target = base+(word&0x3fffffff)
                    step = (word>>51)&0xfff
                else:
                    check(not (word>>62)&1 and (auth or not (word>>43)&255), "bind or tagged format 7")
                    target = base+(word&((1<<(32 if auth else 43))-1))
                    step = (word>>51)&0x7ff
                report["records"] += 1
                detail["records"] += 1
                report["authenticated"] += auth
                report["words_crossing_chain_page"] += int(x+8 > ps)
                report["words_crossing_4k"] += int(r%4096+8 > 4096)
                yield va+r, target, auth, attrs if auth else 0
                if step == 0:
                    break
                x += 4*step


def symbol_names(m, wanted):
    st, n, strings, size = struct.unpack_from("<4I", m.data, m.commands[2])
    result = {}
    for i in range(n):
        idx, typ, _, _, value = struct.unpack_from("<IBBHQ", m.data, st+16*i)
        if typ & 0xe0 or typ & 14 != 14 or value not in wanted:
            continue
        begin = strings+idx
        result.setdefault(value, set()).add(m.data[begin:m.data.index(0,begin,strings+size)].decode())
    return result


def member_layout(kc, stock, chosen, members, metadata_a, metadata_b):
    base = kc.segments["__TEXT"][0]
    check(base == LINK and kc.segments["__TEXT"][2] == 0, "wrong primary KC base")
    by_va = []
    for name,(v,size,off,fs) in kc.segments.items():
        check(v-base == off and size == fs and v%4096 == fs%4096 == 0,
              "not a 4K-aligned 1:1 image span " + name)
        by_va.append((off,off+fs,name))
    by_va.sort()
    gaps = []
    for left,right in zip(by_va,by_va[1:]):
        check(left[1] <= right[0], "overlapping top-level segments")
        if left[1] != right[0]:
            gap = kc.data[left[1]:right[0]]
            gaps.append(dict(after=left[2], size=len(gap), nonzero=len(gap)-gap.count(b"\0")))
    pos = kc.base+32
    permissions = {}
    for _ in range(struct.unpack_from("<I",kc.data,16)[0]):
        cmd,n = struct.unpack_from("<II",kc.data,pos)
        if cmd == 25:
            raw,maximum,initial = struct.unpack_from("<16s32xII",kc.data,pos+8)
            check(maximum & 6 != 6 and initial & 6 != 6, "outer writable executable segment")
            permissions[raw.rstrip(b"\0").decode()] = initial
        pos += n
    ranges, owner = spans(members)
    for bid,m in members.items():
        check(kc.files[bid][0] == m.segments["__TEXT"][0], "entry address mismatch")
        for name,(v,size,off,fs) in m.segments.items():
            if not size:
                continue
            check(v-base == off and any(a <= off and off+size <= b for a,b,_ in by_va),
                  "member outside file mapping " + bid + " " + name)
            if fs < size:
                check(not any(kc.data[off+fs:off+size]), "nonzero BSS backing")
    details = {}
    for bid in chosen:
        orig, new = metadata_a[bid], metadata_b[bid]
        changed = sorted(x for x in orig.keys() | new.keys()
                         if x not in orig or x not in new or orig[x] != new[x])
        check(orig.get("OSBundleLibraries") == new.get("OSBundleLibraries")
              and orig["OSBundleUUID"] == new["OSBundleUUID"], "dependency or identity change")
        details[bid] = {"changed_properties": changed}
        if bid not in members:
            continue
        src, dst = Mach(stock.data, stock.files[bid][1], 11), members[bid]
        check(src.uuid == dst.uuid and dst.uuid.bytes == new["OSBundleUUID"], "member UUID mismatch")
        check(new["_PrelinkExecutableLoadAddr"] & MASK == dst.segments["__TEXT"][0], "bad load address")
        for field in ("_PrelinkExecutableSourceAddr","_PrelinkExecutableLoadAddr","_PrelinkKmodInfo"):
            check(new[field] & MASK == (orig[field]+base-stock.segments["__TEXT"][0]) & MASK,
                  "metadata address differs " + field)
        _,_,f,z = src.segments["__TEXT_EXEC"]
        _,_,g,y = dst.segments["__TEXT_EXEC"]
        check(stock.data[f:f+z] == kc.data[g:g+y], "changed selected executable bytes")
        details[bid]["executable_exact"] = True
        if "_NativePrelinkEarlySecurityInit" in new:
            reg = new["_NativePrelinkEarlySecurityInit"] & MASK
            check(owner(reg,4) == (bid,"__TEXT_EXEC") and reg%4 == 0, "initializer outside selected code")
            details[bid]["initializer_within_own_code"] = True
        if "IOKitPersonalities" in changed:
            details[bid]["removed_personalities"] = sorted(
                orig.get("IOKitPersonalities",{}).keys()-new.get("IOKitPersonalities",{}).keys())
    residual = {}
    for name in ("__TEXT_EXEC","__DATA_CONST","__PRELINK_TEXT","__DATA","__DATA_SPTM"):
        v,size,offset,_ = kc.segments[name]
        cur = v
        total = nonzero = 0
        identical = True
        for lo,hi in [(a,b) for a,b,_,_ in ranges if v <= a < v+size]+[(v+size,v+size)]:
            if lo > cur:
                start = offset+cur-v
                data = kc.data[start:start+lo-cur]
                total += len(data)
                nonzero += len(data)-data.count(b"\0")
                identical &= stock.data[start:start+lo-cur] == data
            cur = hi
        residual[name] = dict(unowned_bytes=total, nonzero=nonzero, same_as_stock=identical)
    _,_,fo,fs = kc.segments["__TEXT_EXEC"]
    preserved = changed = preserved_size = 0
    for bid in stock.files.keys()-kc.files.keys():
        original = Mach(stock.data,stock.files[bid][1],11)
        _,_,off,n = original.segments["__TEXT_EXEC"]
        if fo <= off < off+n <= fo+fs and kc.data[off:off+n] == stock.data[off:off+n]:
            preserved += 1
            preserved_size += n
        else:
            changed += 1
    return dict(prelink_details=details, outer_segment_protections=permissions, unmapped_gaps=gaps,
                residual=residual, excluded_exec_intact_count=preserved,
                excluded_exec_intact_bytes=preserved_size, excluded_exec_other=changed)


def check_chains(kc, stock, native, members, pairs, stats):
    embedded = members[KERNEL]
    selected = {k: Mach(stock.data, stock.files[k][1],11) for k in members if k != KERNEL}
    _, stock_owner = spans(selected)
    _, owner = spans(members)
    records = {}
    sources, targets = Counter(), Counter()
    for slot, target, auth, attrs in chains(kc,8,stats["fileset"]):
        bid, seg = owner(slot,8)
        receiver, target_seg = owner(target)
        check(bid and receiver, "slot or target outside selected members")
        check(slot not in records, "overlapping candidate chains")
        if auth and (attrs >> 17) < 2:
            check(target_seg in ("__TEXT_EXEC","__KLD"), "code key target not executable")
        records[slot] = target,auth,attrs
        sources[bid] += 1
        targets[receiver] += 1
    stats.update(slot_owners=sources, target_owners=targets)
    native_records, checked = {},set()
    for slot,target,auth,attrs in chains(native,7,stats["native"]):
        new_slot = mapped(slot,native,embedded)
        new_target = mapped(target,native,embedded)
        check(records.get(new_slot) == (new_target,auth,attrs), "native slot mismatch at "+hex(slot))
        checked.add(new_slot)
        native_records[slot] = target
    slide = LINK-stock.segments["__TEXT"][0]
    table = {int(k,16):int(v["native"],16) for domain in ("data","functions")
        for k,v in pairs[domain].items()}
    stats.update(kext_sites=0, simple_slide=0, retargeted=0, ordinary_map_differences=[])
    # Derive expected sites from the original KC and selected source spans,
    # independently of which slots happen to survive in the emitted image.
    diffs = []
    for slot,target,auth,attrs in chains(stock,8,stats["stock"]):
        original_owner,_ = stock_owner(slot,8)
        if not original_owner:
            continue
        new_slot = slot+slide
        check(new_slot not in checked and new_slot in records, "missing source slot "+hex(slot))
        check(owner(new_slot,8)[0] == original_owner, "source owner changed")
        checked.add(new_slot)
        actual, new_auth, new_attrs = records[new_slot]
        check((auth,attrs)==(new_auth,new_attrs), "authentication metadata differs")
        stats["kext_sites"] += 1
        if target in table:
            expected = mapped(table[target],native,embedded)
            stats["retargeted"] += 1
            if expected != actual:
                diffs.append((original_owner, new_slot, expected, actual))
        else:
            check(actual == target+slide and stock_owner(target)[0], "unexpected kext destination")
            stats["simple_slide"] += 1
    check(checked == records.keys(), "unaccounted-for candidate slots")
    names = symbol_names(embedded, {x for row in diffs for x in row[2:]})
    for bid,slot,expected,actual in diffs:
        stats["ordinary_map_differences"].append(dict(owner=bid, slot=hex(slot),
            expected=sorted(names.get(expected,[])), actual=sorted(names.get(actual,[]))))
    stats["ordinary_map_targets_exact"] = not diffs
    stats["structural_slot_coverage"] = len(checked)
    return native_records,records


def split_records(m):
    off, length = struct.unpack_from("<II", m.data, load_command(m,0x1e))
    blob = m.data[off:off+length]
    check(len(blob) == length and blob[:1] == b"\x7f", "expected split info v2")
    at = 1

    def read():
        nonlocal at
        value = 0
        for shift in range(0,70,7):
            check(at < length, "truncated split info")
            part = blob[at]
            at += 1
            value |= (part & 127) << shift
            if part < 128:
                check(value <= MASK, "overflowed ULEB")
                return value
        raise ValueError("oversized ULEB")

    for _ in range(read()):
        si,ti = read(),read()
        to = 0
        for _ in range(read()):
            to += read()
            for _ in range(read()):
                kind = read()
                so = 0
                for _ in range(read()):
                    so += read()
                    yield kind,si,so,ti,to
    check(not any(blob[at:]), "nonzero tail in split records")


def signed(value, bits):
    return value-(1<<bits) if value & (1<<(bits-1)) else value


def section_locations(m):
    base,size,off,_ = m.segments["__TEXT"]
    out = [(base,size,off)]
    cursor = m.base+32
    for _ in range(struct.unpack_from("<I",m.data,m.base+16)[0]):
        typ,n = struct.unpack_from("<II",m.data,cursor)
        if typ == 25:
            for pos in range(cursor+72,cursor+n,80):
                out.append(struct.unpack_from("<QQI",m.data,pos+32))
        cursor += n
    return out


def check_split(native, embedded, native_records, output):
    before, after = section_locations(native), section_locations(embedded)
    check(list(native.sections) == list(embedded.sections), "changed section order")
    counts = Counter()
    used, pointers, recorded_words = set(), set(), set()
    for kind,si,so,ti,to in split_records(native):
        width = 8 if kind in (2,4,13) else 4
        check(so+width <= before[si][1] and to <= before[ti][1], "split section overflow")
        source = before[si][0]+so
        check(source not in used, "duplicate split relocation")
        used.add(source)
        recorded_words.update(before[si][2]+so+i for i in range(0,width,4))
        target = before[ti][0]+to
        new_src = after[si][0]+so
        new_dst = after[ti][0]+to
        counts[str(kind)] += 1
        if kind in (2,13):
            check(native_records[source] == target and output[new_src][0] == new_dst,
                  "split and chain targets disagree")
            pointers.add(source)
            continue
        old, new = (int.from_bytes(m.data[parts[si][2]+so:parts[si][2]+so+width],"little")
                    for m,parts in ((native,before),(embedded,after)))
        if kind in (3,4):
            check(signed(new,8*width)-signed(old,8*width) == (new_dst-target)-(new_src-source),
                  "split relative displacement mismatch")
        elif kind == 5:
            check(old & 0x9f00001f == new & 0x9f00001f and old & 0x9f000000 == 0x90000000,
                  "ADRP register or opcode mismatch")
            for word,pc,dest in ((old,source,target),(new,new_src,new_dst)):
                page = signed(((word >> 3)&0x1ffffc) | ((word >> 29)&3),21)
                check((pc>>12)+page == dest>>12, "ADRP target page mismatch")
        elif kind == 6:
            check(new == old and (target & 4095) == (new_dst & 4095), "changed page offset")
            if new & 0xffc00000 == 0x91000000:
                scale = 0
            else:
                check(new & 0x3b000000 == 0x39000000, "unexpected offset instruction")
                scale = 4 if new & 0x04800000 == 0x04800000 else new >> 30
            check(((new>>10)<<scale)&4095 == new_dst&4095, "page offset disagrees with target")
        elif kind == 7:
            check(old >> 26 == new >> 26 and old & 0x7c000000 == 0x14000000, "branch opcode")
            for word,pc,dest in ((old,source,target),(new,new_src,new_dst)):
                check(pc+4*signed(word & 0x3ffffff,26) == dest, "branch target mismatch")
        else:
            raise ValueError("unsupported split kind")
    check(pointers == native_records.keys(), "native fixup omitted from split information")
    changed = {}
    for name in ("__TEXT_EXEC","__KLD"):
        _,_,start,size = native.segments[name]
        _,_,dest,newsize = embedded.segments[name]
        check(size == newsize and size%4 == 0, "unexpected XNU text size")
        left = memoryview(native.data)[start:start+size].cast("I")
        right = memoryview(embedded.data)[dest:dest+size].cast("I")
        changes = {start+i*4 for i,(x,y) in enumerate(zip(left,right)) if x != y}
        check(not changes-recorded_words, "unexpected executable change outside split information")
        changed[name] = len(changes)
    return dict(by_kind=counts, total=len(used), pointers=len(pointers),
                changed_executable_words_at_split_sites=changed)


def audit(args):
    data = args.candidate.read_bytes()
    digest = sha256(data).hexdigest()
    check(digest == args.sha256, "candidate hash differs")
    kc = Mach(data,0,12)
    stock = Mach(args.stock.read_bytes(),0,12)
    native = Mach(args.native.read_bytes(),0,2)
    original_hash = sha256(stock.data).hexdigest()
    native_hash = sha256(native.data).hexdigest()
    pairs = json.loads(args.mapping.read_text())
    check(original_hash == KC_SHA and pairs["inputs"]["kernelcache_sha256"] == original_hash
          and pairs["inputs"]["native_sha256"] == native_hash
          and pairs["inputs"]["entry"] == KERNEL and not pairs["conflicts"],
          "pairing inputs differ or conflict")
    original, selected = metadata(stock), metadata(kc)
    chosen = closure(original,ROOTS)
    check(set(chosen) == selected.keys() and set(closure(selected,ROOTS)) == set(chosen),
          "prelink closure not exact")
    expected = {b for b in chosen if b in stock.files} | {KERNEL}
    check(expected == kc.files.keys(), "unexpected fileset members")
    members = {b:Mach(data,off,2 if b == KERNEL else 11) for b,(_,off) in kc.files.items()}
    embedded = members[KERNEL]
    check(embedded.uuid == native.uuid and int(embedded.description["flags"],16)&0x80000000
          and struct.unpack_from("<I",data,embedded.base+32)[0] == 25
          and next(iter(embedded.segments)) == "__TEXT", "embedded XNU identity or flags")
    entry = []
    for m in (native,embedded,kc):
        pos = load_command(m,5)
        check(struct.unpack_from("<II",m.data,pos) == (6,68), "wrong thread state flavor")
        entry.append(struct.unpack_from("<Q",m.data,pos+264)[0])
    check(entry[1] == entry[2] == mapped(entry[0],native,embedded)
          and "__start" in symbol_names(embedded,{entry[1]}).get(entry[1],set()), "entry mismatch")
    layout = member_layout(kc,stock,chosen,members,original,selected)
    stats = {k:{} for k in ("fileset","native","stock")}
    records,output = check_chains(kc,stock,native,members,pairs,stats)
    split = check_split(native,embedded,records,output)
    return dict(status="STATIC_AUDIT_COMPLETE", candidate_sha256=digest, native_sha256=native_hash,
                stock_sha256=original_hash, mapping_sha256=sha256(args.mapping.read_bytes()).hexdigest(),
                outer_entry_va=hex(entry[2]), outer_entry_offset=hex(entry[2]-LINK),
                candidate_bytes=len(data), registered_fileset_entries=sorted(members),
                registered_closure_exact=True, registered_closure=chosen, layout=layout,
                fixups=stats, native_split_records=split,
                only_selected_executable_bytes=(layout["residual"]["__TEXT_EXEC"]["nonzero"] == 0),
                signature_validation="NOT_PERFORMED", runtime_abi="NOT_TESTED", boot_demonstrated=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("candidate","stock","native","mapping"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--sha256",required=True,help="Expected candidate SHA-256")
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args),indent=2,sort_keys=True))
    except (KeyError,IndexError,ValueError,OSError,struct.error) as exc:
        print(json.dumps(dict(status="ERROR", reason=str(exc))))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
