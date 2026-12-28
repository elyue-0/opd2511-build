"""Read the actual arm64e relocatable inputs. No import remapping or absolute bindings."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import os
import stat
from struct import unpack_from as get
import subprocess

DRIVER = "NativeVirtioBlock-bound"
BASE = "IOBlockStorageDevice"
PARTS = (DRIVER, "verified_root", "xnu_crypto", "binding")
DATA = {"_opd_root_rule", "_verified_root_key", "_verified_root_manifest", "_verified_root_manifest_bytes"}
GATES = {"_opd_root_open", "_vr_verify_block", "_vr_xnu_crypto"}
WEAK = {"_native_ufs_block_authenticates"}
KMEM = {"_kmem_alloc_guard", "_kmem_free_guard"}
RESERVED = "__ZN15OSMetaClassBase25_RESERVEDOSMetaClassBase3Ev"
DISPATCH = "__ZN15OSMetaClassBase8DispatchE5IORPC"
STORAGE_SHA = "ac8a5d073bdd2d25ea9c54e12d1426b503ecc7572f4e638c9d3c53215f63baf4"
APPL = 0xc0000002


def need(test, reason):
    if not test:
        raise ValueError(reason)


def policy_path(temp):
    parent = temp / "opd2511-owner-policy"
    path = parent / "policy.c"
    if not os.path.lexists(parent):
        return None
    info = parent.lstat()
    need(parent.resolve(strict=True) == parent and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "policy directory")
    if not os.path.lexists(path):
        return None
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
         and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_size > 0, "policy file")
    return path


@dataclass
class Symbols:
    defined: set
    strong: set
    weak: set
    private: set
    auth: int = 0
    table: tuple = ()


def symbols(raw, *, kernel=False, cls=None, subtype=APPL):
    magic, cpu, sub, kind, count, length = get("<6I", raw)
    end = 32 + length
    need((magic,cpu,kind)==(0xfeedfacf,0x100000c,1) and (kernel or sub == subtype)
         and 0 < count <= length//8 and end <= len(raw), "arm64e object header")
    sections, tab, deploy, cursor = [None], None, [], 32
    for _ in range(count):
        code, size = get("<II",raw,cursor)
        need(8 <= size <= end-cursor and not size%8, "load command bounds")
        if code == 25:
            need(size >= 72 and size == 72+80*get("<I",raw,cursor+64)[0], "section count")
            for at in range(cursor+72,cursor+size,80):
                sections.append(get("<QQI4xII",raw,at+32))
        if code == 2:
            need(size == 24 and tab is None, "one symbol table")
            tab = get("<4I",raw,cursor+8)
        if code == 50:
            need(size >= 24, "short version")
            deploy.append(get("<II",raw,cursor+8))
        need(kernel or code != 29, "unexpected signed object")
        cursor += size
    need(cursor == end and (kernel or deploy == [(2,27 << 16)]), "object deployment")
    row = Symbols(set(),set(),set(),set())
    if kernel and not tab:
        return row
    need(tab is not None, "missing symbol table")
    start, n, strings, limit = tab
    need(end <= start <= start+16*n <= strings <= strings+limit <= len(raw), "nlist bounds")
    names, locator = [], None
    for i in range(n):
        ix, t, sec, flags, value = get("<IBBHQ",raw,start+16*i)
        need(ix < limit, "string offset")
        name = raw[strings+ix:raw.index(0,strings+ix,strings+limit)].decode()
        if not kernel:
            names.append((name, t, sec))
        if t & 0xe0 or not t & 1:
            continue
        if t & 14 == 14:
            need(0 < sec < len(sections), "external section")
            if cls and name == "__ZTV"+str(len(cls))+cls:
                need(locator is None, "duplicate class table")
                locator = sec,value
            if kernel and flags & 0x80:
                continue
            need(kernel or not flags & 0x80, "weak component definition")
            row.defined.add(name)
            if t & 16:
                row.private.add(name)
        elif not kernel:
            need(t == 1 and not sec and not value, "absolute, indirect or common symbol")
            (row.weak if flags & 0x40 else row.strong).add(name)
    if kernel:
        return row
    need(not (row.weak & row.strong or row.defined & (row.weak|row.strong)), "symbol strength")
    slots = {}
    for sec, (va, extent, off, reloc, nr) in enumerate(sections[1:],1):
        need(reloc+nr*8 <= len(raw), "relocation range")
        for j in range(nr):
            delta, info = get("<II",raw,reloc+8*j)
            if info >> 28 != 11:
                continue
            row.auth += 1
            if not locator or sec != locator[0]:
                continue
            relative = va+delta-locator[1]-16
            if 0 <= relative < 326*8:
                index = info & 0xffffff
                need(info >> 24 == 0xbe and index < n and relative%8 == 0 and relative not in slots
                     and delta+8 <= extent and end <= off <= len(raw)-extent, "auth relocation")
                word = get("<Q",raw,off+delta)[0]
                need(word >> 48 == 0x8001 and not word & 0xffffffff, "dispatch authentication")
                target,typ,sect = names[index]
                is_method = target.startswith(("__ZN"+str(len(cls))+cls,"__ZNK"+str(len(cls))+cls))
                if is_method:
                    need(typ in (14,15) and 0 < sect < len(sections), "non-local override")
                else:
                    need(typ==1 and not sect, "inherited reference")
                slots[relative] = target, word >> 32
    if cls:
        need(len(slots) == 326, "incomplete dispatch table")
        row.table = tuple(slots[k] for k in sorted(slots))
    return row


def compare_base(driver, base):
    need(len(driver.table) == len(base.table) == 326, "method count")
    overrides = 0
    for (name, attr), (parent, expected) in zip(driver.table,base.table,strict=True):
        need(attr == expected and name != "___cxa_pure_virtual", "dispatch attributes")
        if name != parent:
            need(name.startswith(("__ZN17NativeVirtioBlock","__ZNK17NativeVirtioBlock")), "override")
            overrides += 1
    need(overrides == 25 and sum(n=="___cxa_pure_virtual" for n,_ in base.table)==14,
         "override coverage")
    need(driver.table[16][0] in (RESERVED,DISPATCH), "slot 16")
    return dict(slots=326, overrides=overrides, slot16="reserved3" if driver.table[16][0]==RESERVED else "dispatch")


def facts(row):
    """Report symbol totals and known interfaces, without unfiltered tool output."""
    return dict(strong=len(row.strong), weak=len(row.weak), definitions=len(row.defined),
                ufs_in_strong=bool(row.strong & WEAK), ufs_in_weak=bool(row.weak & WEAK),
                ufs_defined=bool(row.defined & WEAK), auth=row.auth,
                other_weak_sha256=sorted(sha256(s.encode()).hexdigest() for s in row.weak-WEAK)[:16])


def compare_vm(original, vm):
    need(not (vm.defined | vm.strong | vm.weak) & WEAK and not vm.weak, "non-VirtIO provider")
    need(vm.defined == original.defined and vm.strong == original.strong-WEAK and
         vm.private == original.private and vm.table == original.table, "unexpected VM delta")


def verify_control(original, vm):
    compare_vm(original,vm)
    need(not original.defined & WEAK and original.weak <= WEAK, "control imports")


def isolate_reference(original, vm):
    """The comparison driver is never a link input. Retain its independent rejection."""
    compare_vm(original,vm)
    rejected = bool(original.defined & WEAK or original.weak - WEAK)
    if not rejected:
        verify_control(original,vm)
    return dict(eligible_for_link=False, control_import_check="REJECTED" if rejected else "EXPECTED",
                same_critical_abi=True,extra_weak=len(original.weak-WEAK),
                extra_weak_names_mention_ufs=sum("native_ufs_block_authenticates" in name
                                                for name in original.weak-WEAK))


def link_members(files):
    required = (*PARTS,"policy")
    need(files == required, "only the reviewed VM components may be linked")
    return [stem+".o" for stem in required]


def make_archive(folder, files, archiver, env, result, report):
    """Use the native archiver and verify every member against its inspected bytes."""
    names = link_members(files)
    path = folder/"owner-vm.a"
    need(not os.path.lexists(path), "existing VM archive")
    def ar(*args):
        return subprocess.check_output([archiver,*args],cwd=folder,env=env,timeout=60)
    ar("-rcs",path,*names)
    report["archive"] = row = dict(sha256=sha256(path.read_bytes()).hexdigest(),verified_members=0)
    members = ar("-t",path).decode().splitlines()
    if members and members[0] in ("__.SYMDEF", "__.SYMDEF SORTED"):
        members = members[1:]
    need(members == names, "unexpected archive member")
    for name in names:
        data = ar("-p",path,name)
        need(data == (folder/name).read_bytes() and
             sha256(data).hexdigest() == result["objects"][Path(name).stem]["sha256"], "archive payload")
        row["verified_members"] += 1
    return path


def inventory(target, storage, kernel):
    io = {s for s in target.strong if BASE in s}
    other = target.strong - io - DATA - kernel.defined
    return dict(storage_count=len(io), storage_missing=len(io-storage.defined),
                storage_sha256=sha256("".join(s+"\n" for s in sorted(io)).encode()).hexdigest(),
                overlapping=len(kernel.defined & (io|DATA|target.defined|target.weak)),
                allocator_provider_count=len(KMEM & kernel.defined),
                dispatch_provider_count=len({RESERVED,DISPATCH} & kernel.defined),
                unaccounted=len(other),
                unaccounted_sha256=sorted(sha256(s.encode()).hexdigest() for s in other)[:20])


def combine(parts, policy, *, vm_only=False):
    driver = parts[DRIVER]
    need(set(parts) == set(PARTS) | ({"policy"} if policy else set()), "component set")
    need(GATES | (DATA-{"_opd_root_rule"}) <= driver.strong and "_vr_open" not in driver.strong,
         "direct owner gate")
    need({"_opd_root_rule","_vr_open"} <= parts["binding"].strong
         and "_opd_root_open" in parts["binding"].defined
         and {"_vr_verify_block","_vr_open"} <= parts["verified_root"].defined
         and "_vr_xnu_crypto" in parts["xnu_crypto"].defined, "provider coverage")
    if policy:
        need(parts["policy"].defined == DATA and not parts["policy"].strong
             and not parts["policy"].weak, "policy definitions")
    defs, refs, weak, auth = set(), set(), set(), 0
    for p in parts.values():
        need(not defs & p.defined and not p.private, "duplicate or private component definition")
        defs.update(p.defined)
        refs.update(p.strong)
        weak.update(p.weak)
        auth += p.auth
    if vm_only:
        need(not weak and not (defs|refs) & WEAK, "non-VirtIO reference")
    else:
        need(not weak & (defs|refs) and weak == WEAK, "weak reference changed")
    need(defs & DATA == (DATA if policy else set()), "policy source")
    return Symbols(defs,refs-defs,weak,set(),auth,driver.table)


def classify(target, storage, kernel, policy):
    io = {s for s in target.strong if BASE in s}
    expected = sha256("".join(s+"\n" for s in sorted(io)).encode()).hexdigest()
    need(len(io) == 43 and expected == STORAGE_SHA and io <= storage.defined, "storage interface")
    need(not kernel.defined & (io|DATA|target.defined|target.weak), "competing definition")
    need(KMEM <= kernel.defined and {RESERVED,DISPATCH} <= kernel.defined, "kernel providers")
    other = target.strong - io - DATA - kernel.defined
    need(not other, "unexpected unresolved references")
    private = target.strong & kernel.private
    return dict(strong=len(target.strong), weak=len(target.weak), kernel_matches=len(target.strong & kernel.defined),
                private_external=len(private), allocator_matches=len(target.strong & KMEM & kernel.defined),
                storage_reference_only=len(io), policy_data_pending=len(target.strong & DATA),
                policy_supplied=policy, authenticated_relocations=target.auth,
                kernel_linked=False, kpi_qualified=False, dispatch_qualified=False)


def kernel_symbols(root, files):
    merged = Symbols(set(),set(),set(),set())
    for rel in files:
        part = symbols((root/rel).read_bytes(),kernel=True)
        merged.defined.update(part.defined)
        merged.private.update(part.private)
    return merged


def inspect_inputs(folder, result, policy, report):
    need(result["status"]=="OBJECT_PASS", "driver compilation")
    files = (*PARTS, *(("policy",) if policy else ()))
    parts = {}
    report["interfaces"] = {}
    for name in ("reference", *files, BASE):
        path = folder/(name+".o")
        need(path.resolve(strict=True)==path and path.is_file() and path.stat().st_nlink==1, "object location")
        raw = path.read_bytes()
        need(sha256(raw).hexdigest()==result["objects"][name]["sha256"], "changed input")
        cls = BASE if name==BASE else ("NativeVirtioBlock" if name in (DRIVER,"reference") else None)
        parts[name] = symbols(raw,cls=cls)
        report["interfaces"][name] = facts(parts[name])
    original = parts.pop("reference")
    report["comparison_only"] = isolate_reference(original,parts[DRIVER])
    ref = parts.pop(BASE)
    dispatch = compare_base(parts[DRIVER],ref)
    return files, combine(parts,policy,vm_only=True), ref, dispatch


def partial(folder, files, expected, linker, env, report, *, archive=None):
    names = link_members(files)
    need(not expected.weak and not WEAK & (expected.defined | expected.strong), "unapproved provider")
    inputs = [folder/name for name in names]
    key = "relocatable"
    if archive is not None:
        need(archive == folder/"owner-vm.a" and report["archive"]["verified_members"] == len(names)
             and sha256(archive.read_bytes()).hexdigest() == report["archive"]["sha256"], "archive changed")
        inputs = ["-force_load",archive]
        key = "force_loaded"
    out = folder/("owner-"+key+".o")
    need(not os.path.lexists(out), "existing partial")
    proc = subprocess.run([linker,"-r","-arch","arm64e","-platform_version","ios","27.0","27.0",
                           "-o",out,*inputs],cwd=folder,env=env,timeout=120,capture_output=True)
    log = proc.stderr.lower()
    tags = ["unsupported","not supported","incompatible","architecture","undefined","duplicate",
            "ignored","deprecated","unknown option","malformed","not implemented","platform","warning"]
    report[key] = row = dict(exit_code=proc.returncode,diagnostics=[tag for tag in tags if tag.encode() in log])
    need(proc.returncode == 0 and b"ignored" not in log, "partial link rejected")
    data = out.read_bytes()
    row.update(bytes=len(data),sha256=sha256(data).hexdigest(),subtype=hex(get("<I",data,8)[0]))
    linked = symbols(data,cls="NativeVirtioBlock")
    row.update(facts(linked), same_dispatch=linked.table == expected.table,
               same_symbols=linked.strong == expected.strong,
               same_definitions=linked.defined == expected.defined)
    need(linked == expected, "partial-link symbol, authenticated relocation or dispatch drift")
    return dict(status="RELOCATABLE_ONLY", components=len(files),
                unresolved_strong=len(linked.strong), unresolved_weak=len(linked.weak),
                authenticated_relocations=linked.auth,dispatch_preserved=True)
