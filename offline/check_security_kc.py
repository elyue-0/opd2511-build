#!/usr/bin/env python3
"""Read-only metadata and import comparison for the pinned 26C5035r KC.

Reads original plists, Mach-O load commands, symbol tables and KPI sets only.
Does not execute, extract, relink, sign or authenticate any Apple component.
A successful audit is not permission to load, or evidence of runtime ABI compatibility.
"""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import sys
import uuid
from collections import Counter
from functools import lru_cache

KC_SHA = "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9"
ROOTS = ("com.apple.security.AppleImage4", "com.apple.driver.AppleMobileFileIntegrity")
REGISTRATION = {
    ROOTS[0]: ["_img4_interface_register"],
    ROOTS[1]: ["_amfi_interface_register", "_amfi_core_entitlements_register"],
    "com.apple.security.Image4": ["_image4_v2_interface_register"],
}
MASK = (1 << 64) - 1


def check(ok, what):
    if not ok:
        raise ValueError(what)


def unique(items, field):
    out = {}
    for row in items:
        key = row[field]
        check(key not in out, "duplicate " + field + " " + key)
        out[key] = row
    return out


def version(value):
    """The KEXT version subset used by this closure, including 9.0.0d8 and 1.0b1."""
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:(d|a|b|fc|f)(\d+))?", value)
    check(m, "unsupported KEXT version " + value)
    major, minor, patch, stage, build = m.groups()
    rank = {"d": 0, "a": 1, "b": 2, "fc": 3, "f": 3, None: 4}
    return int(major), int(minor or 0), int(patch or 0), rank[stage], int(build or 0)


def accepts(meta, req):
    return version(meta["OSBundleCompatibleVersion"]) <= version(req) <= version(meta["CFBundleVersion"])


def libraries(meta):
    for key in ("OSBundleLibraries_arm64e", "OSBundleLibraries_arm64", "OSBundleLibraries"):
        if key in meta:
            return meta[key]
    return {}


def closure(meta, seeds):
    names = set()
    pending = list(seeds)
    while pending:
        b = pending.pop()
        if b in names:
            continue
        check(b in meta, "missing dependency " + b)
        names.add(b)
        pending.extend(libraries(meta[b]))
    return sorted(names)


class Mach:
    def __init__(self, data, base, kind):
        self.data = data
        self.base = base
        self.sections, self.files, self.commands, self.segments = {}, {}, {}, {}
        magic, cpu, subtype, typ, count, length, flags, _ = struct.unpack_from("<8I", data, base)
        check((magic, cpu, subtype, typ) == (0xfeedfacf, 0x100000c, 0xc0000002, kind),
              "unexpected Mach-O format or arm64e ABI at " + hex(base))
        at = base + 32
        end = at + length
        check(count <= length // 8 and end <= len(data), "load command bounds")
        for _ in range(count):
            cmd, size = struct.unpack_from("<2I", data, at)
            check(size >= 8 and size % 8 == 0 and at+size <= end, "malformed load command")
            if cmd == 0x19:
                raw, vm, vs, fo, fs, _, _, ns, _ = struct.unpack_from("<16s4Q4I", data, at+8)
                name = raw.rstrip(b"\0").decode("ascii")
                check(name not in self.segments and size == 72 + ns*80 and fo+fs <= len(data),
                      "invalid segment " + name)
                self.segments[name] = (vm, vs, fo, fs)
                for j in range(ns):
                    sect, seg, _, sz, off = struct.unpack_from("<16s16sQQI", data, at+72+80*j)
                    key = name, sect.rstrip(b"\0").decode("ascii")
                    check(seg == raw and key not in self.sections, "invalid section " + repr(key))
                    self.sections[key] = off, sz
            elif cmd == 0x80000035:
                check(size >= 32, "short fileset entry")
                addr, off, index, _ = struct.unpack_from("<QQII", data, at+8)
                check(32 <= index < size and off+32 <= len(data), "bad fileset entry")
                name = data[at+index:data.index(0, at+index, at+size)].decode("ascii")
                check(name and name not in self.files, "duplicate fileset entry")
                self.files[name] = addr, off
            elif cmd in (2, 11, 27, 29, 43):
                check(cmd not in self.commands and size == {2:24, 11:80, 27:24, 29:16, 43:16}[cmd],
                      "duplicate or short metadata command")
                self.commands[cmd] = at+8
            at += size
        check(at == end and self.segments["__TEXT"][2] == base, "bad Mach-O header alignment")
        off = self.commands[27]
        self.uuid = uuid.UUID(bytes=data[off:off+16])
        self.description = {"arch": "arm64e", "cpu_subtype": hex(subtype), "filetype": hex(typ),
                            "flags": hex(flags), "uuid": str(self.uuid), "LC_CODE_SIGNATURE": 29 in self.commands,
                            "LC_DYLIB_CODE_SIGN_DRS": 43 in self.commands}
        if 29 in self.commands:
            start, size = struct.unpack_from("<II", data, self.commands[29])
            check(size and start+size <= len(data), "code signature metadata bounds")
            self.description["code_signature_bytes"] = size

    def plist(self, segment, section):
        off, length = self.sections[segment, section]
        _, _, fo, fs = self.segments[segment]
        check(fo <= off < off+length <= fo+fs, "bad property list bounds")
        blob = self.data[off:off+length]
        return plistlib.loads(blob if blob.startswith(b"bplist") else blob.rstrip(b"\0"))

    @lru_cache(None)
    def symbols(self):
        data = self.data
        st, n, strings, size = struct.unpack_from("<4I", data, self.commands[2])
        _, _, fo, fs = self.segments["__LINKEDIT"]
        check(fo <= st <= st+16*n <= fo+fs and fo <= strings < strings+size <= fo+fs,
              "bad symbol or string table")
        _, _, first, count, undef, unc = struct.unpack_from("<6I", data, self.commands[11])
        check(first+count == undef and undef+unc == n, "DYSYMTAB range mismatch")
        exports, required, weak = set(), set(), set()
        for i in range(first, n):
            index, typ, _, desc, val = struct.unpack_from("<IBBHQ", data, st+16*i)
            check(index < size, "bad symbol name index")
            start = strings+index
            name = data[start:data.index(0, start, strings+size)].decode()
            if i < undef:
                check(typ in (0x0f, 0x03), "unsupported external definition")
                exports.add(name)
            else:
                check(typ == 1 and val == 0, "unsupported external reference")
                (weak if desc & 0x40 else required).add(name)
        check(not required & weak, "conflicting reference strength")
        return exports, required, weak


def kpi_sets(kernel):
    plist = kernel.plist("__LINKINFO", "__symbolsets")
    sets = unique(plist["SymbolsSets"], "CFBundleIdentifier")
    exports, _, _ = kernel.symbols()
    names = {}
    for bid, row in sets.items():
        table = {}
        for spec in row["Symbols"]:
            if "SymbolPrefix" in spec:
                table.update((s, s) for s in exports if s.startswith(spec["SymbolPrefix"]))
            else:
                s = spec["SymbolName"]
                target = spec.get("AliasTarget", s)
                if target in exports:
                    table[s] = target
        names[bid] = table
    return sets, names


def compare_manifest(manifest, im4p):
    info = plistlib.loads(manifest.read_bytes())
    check(info["ProductBuildVersion"] == "26C5035r", "wrong manifest build")
    digest = hashlib.sha384(im4p.read_bytes()).digest()
    variants = []
    for identity in info["BuildIdentities"]:
        if identity["Info"].get("DeviceClass") != "k114cap":
            continue
        kc = identity["Manifest"]["KernelCache"]
        check(int(identity["ApChipID"], 0) == 0x6050 and int(identity["ApBoardID"], 0) == 4
              and kc["Info"]["Path"] == "kernelcache.release.mac17j" and kc["Trusted"] is True
              and kc["Digest"] == digest, "KernelCache manifest metadata mismatch")
        variants.append(identity["Info"]["Variant"])
    check(variants, "no matching build identity")
    return dict(build=info["ProductBuildVersion"], kernel="kernelcache.release.mac17j",
                variants=variants, im4p_sha384=digest.hex(), manifest_digest_matches=True,
                manifest_trusted_attribute=True, manifest_signature_checked=False,
                decompression_reproduced=False)


def dependencies(meta, ids, m1sets):
    rows = []
    for bid in ids:
        for name, req in sorted(libraries(meta[bid]).items()):
            row = dict(consumer=bid, provider=name, required=req, stock_version_ok=accepts(meta[name], req))
            if meta[name].get("OSKernelResource"):
                row["m1_kpi_version_ok"] = name in m1sets and accepts(m1sets[name], req)
            rows.append(row)
    return rows


def summarize(values, m1, stock, kpi, oldkpi, providers):
    def provider_map(symbols):
        return {k: sorted(x & symbols) for k, x in providers.items() if x & symbols}
    supplied = set().union(*providers.values())
    kernel = values - supplied
    unlisted = kernel - kpi.keys()
    both = values & m1 & supplied
    return dict(total=len(values), m1_exact_external=len(values & m1),
                missing_m1_external=sorted(values - m1),
                missing_m1_by_direct_provider=provider_map(values - m1),
                exact_external_overlap=provider_map(both),
                required_from_kernel=len(kernel), stock_kpi=len(kernel & oldkpi.keys()),
                m1_kpi=len(kernel & kpi.keys()), m1_unlisted=sorted(unlisted),
                m1_unlisted_reserved=sum("_RESERVED" in s for s in unlisted),
                m1_kpi_aliases={s:kpi[s] for s in sorted(kernel & kpi.keys()) if s != kpi[s]},
                alias_disagreements=sorted(s for s in kernel & kpi.keys() & oldkpi.keys() if kpi[s]!=oldkpi[s]),
                absent_stock_kpi_and_dependencies=sorted(kernel - oldkpi.keys()),
                absent_stock_external_and_dependencies=sorted(kernel - stock),
                absent_m1_external_and_dependencies=sorted(kernel - m1))


def audit(args):
    data = args.kernelcache.read_bytes()
    check(hashlib.sha256(data).hexdigest() == KC_SHA, "wrong decompressed KC SHA-256")
    kc = Mach(data, 0, 12)
    prelink = kc.plist("__PRELINK_INFO", "__info")
    check(uuid.UUID(bytes=prelink["_PrelinkKCID"]) == kc.uuid, "outer UUID mismatch")
    meta = unique(prelink["_PrelinkInfoDictionary"], "CFBundleIdentifier")
    ids = closure(meta, ROOTS)
    stock = Mach(data, kc.files["com.apple.kernel"][1], 2)
    local = Mach(args.m1.read_bytes(), 0, 2)
    oldsets, oldnames = kpi_sets(stock)
    m1sets, names = kpi_sets(local)
    ke, _, _ = stock.symbols()
    me, _, _ = local.symbols()
    deps = dependencies(meta, ids, m1sets)
    report = dict(kc={**kc.description, "sha256": KC_SHA, "entries": len(kc.files),
                      "prelink_records": len(meta), "kernel": stock.description},
                  m1={**local.description, "sha256": hashlib.sha256(local.data).hexdigest()},
                  roots=list(ROOTS), closure={b:closure(meta, [b]) for b in ROOTS},
                  versions=deps, bundles={}, registrations={}, signature_validation="NOT_PERFORMED",
                  runtime_abi="NOT_TESTED", loadability="NOT_TESTED")
    if args.manifest:
        report["source_metadata"] = compare_manifest(args.manifest, args.im4p)
    modules = {}
    for bid in ids:
        row = meta[bid]
        output = report["bundles"][bid] = {k:row[k] for k in (
            "CFBundleIdentifier", "CFBundleExecutable", "CFBundleVersion", "CFBundleSupportedPlatforms",
            "OSBundleCompatibleVersion", "OSBundleRequired", "OSKernelResource", "AppleSecurityExtension",
            "AppleKernelExternalComponent", "LSMinimumSystemVersion", "DTPlatformName", "DTPlatformVersion",
            "DTPlatformBuild", "DTSDKBuild", "_PrelinkBundlePath", "_PrelinkExecutableSize") if k in row}
        output["OSBundleLibraries"] = libraries(row)
        uid = uuid.UUID(bytes=row["OSBundleUUID"])
        output["OSBundleUUID"] = str(uid)
        digest = row.get("_InfoPlistDigest", b"")
        output["_InfoPlistDigest_bytes"] = len(digest)
        output["_InfoPlistDigest_hex"] = digest.hex()
        if row.get("OSKernelResource"):
            check(bid not in kc.files and bid in oldsets, "unexpected KPI member " + bid)
            output["m1_kpi_version"] = m1sets.get(bid, {}).get("CFBundleVersion")
            continue
        va, offset = kc.files[bid]
        image = modules[bid] = Mach(data, offset, 11)
        check(image.uuid == uid and va == image.segments["__TEXT"][0]
              and va == row["_PrelinkExecutableLoadAddr"] & MASK and row["_PrelinkKmodInfo"],
              "inconsistent prelink metadata " + bid)
        check(row["CFBundleExecutable"] == row["_PrelinkExecutableRelativePath"].rsplit("/",1)[-1],
              "executable identity mismatch")
        if bid in ROOTS:
            check(row.get("AppleSecurityExtension") is True, "missing security declaration")
        output["mach"] = image.description
        output["embedded_info_plist"] = ("__TEXT","__info_plist") in image.sections
        if output["embedded_info_plist"]:
            inner = image.plist("__TEXT", "__info_plist")
            check(inner["CFBundleIdentifier"] == bid, "inconsistent embedded bundle identifier")
        output["external_definitions"] = len(image.symbols()[0])
    providers = {b: image.symbols()[0] for b,image in modules.items()}
    strong, weak = set(), set()
    unlisted = set()
    for bid, image in modules.items():
        libs = libraries(meta[bid])
        symbols = image.symbols()
        direct = {b:providers[b] for b in libs if b in providers}
        kpi = {s:t for b in libs for s,t in names.get(b,{}).items()}
        oldkpi = {s:t for b in libs for s,t in oldnames.get(b,{}).items()}
        out = report["bundles"][bid]
        for category, values in zip(("strong", "weak"), symbols[1:]):
            out[category] = summarize(values, me, ke, kpi, oldkpi, direct)
            if category == "strong":
                unlisted.update(out[category]["m1_unlisted"])
        strong.update(symbols[1])
        weak.update(symbols[2])
        for func in REGISTRATION.get(bid, []):
            report["registrations"][func] = dict(consumer=bid, strong_import=func in symbols[1],
                m1_external=func in me, m1_kpi=func in kpi, stock_kpi=func in oldkpi)
    local_kpi = {s:t for b in ids for s,t in names.get(b,{}).items()}
    stock_kpi = {s:t for b in ids for s,t in oldnames.get(b,{}).items()}
    summary = report["summary"] = dict(bundle_ids=len(ids), modules=len(modules), kpi=len(ids)-len(modules),
        dependencies=len(deps), stock_version_mismatches=sum(not v["stock_version_ok"] for v in deps),
        m1_version_mismatches=sum(not v.get("m1_kpi_version_ok",True) for v in deps),
        strong=summarize(strong, me, ke, local_kpi, stock_kpi, providers),
        weak=summarize(weak, me, ke, local_kpi, stock_kpi, providers))
    summary["strong_unlisted_by_stock_kpi"] = {b:len(unlisted & oldnames[b].keys()) for b in ids
                                                if b in oldnames and unlisted & oldnames[b].keys()}
    summary["direct_m1_external_names_cover_all_strong_imports"] = not bool(strong - me)
    summary["m1_declared_kpi_and_direct_dependencies_cover_all_strong_imports"] = not unlisted
    summary["metadata_audit"] = "COMPLETE"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernelcache", type=Path)
    parser.add_argument("m1", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--im4p", type=Path)
    args = parser.parse_args()
    if bool(args.manifest) != bool(args.im4p):
        parser.error("provide both --manifest and --im4p")
    try:
        print(json.dumps(audit(args), indent=2, sort_keys=True))
    except (KeyError, ValueError, struct.error, OSError, plistlib.InvalidFileException) as exc:
        print(json.dumps({"metadata_audit":"ERROR", "error":str(exc)}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
