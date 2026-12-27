"""Read-only 26C5035r consumer ABI audit. No loading, declaration or image edits.

Use --historical for the SHA-pinned five-root controls. Use --noctf and
--sha256 for a separately admitted cold kernel. An optional --fileset and
--fileset-sha256 pair checks the actual selected fixups too. A successful
observation always exits 2 with runtime and policy admission on HOLD.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import plistlib
import re
import struct
import tomllib

from . import configure, derive as d, prelink as p
from .derive import canonical, checked, digest, need

APPLE_REPO = d.ROOT.parent / 'b33-xnu-work/source-cache/xnu'
BUNDLES = ('IOKit', 'Libkern', 'Private')
PROFILE_SET = '72ec2958943a833f71e7a24f93f971963efa0967725a25613846a8b7df5d65a6'
BASELINE = '2b24a1e2a8317e5ffa3c58bf30cc75fc7986001afa57f0ecc6efd7133e817d3a'
HEADERS = ('bsd/sys/buf.h', 'bsd/sys/codesign.h', 'bsd/sys/csr.h', 'libkern/libkern/crypto/aesxts.h')
BASE = '__ZN15OSMetaClassBase25_RESERVEDOSMetaClassBase'
PREV, SPECIAL, NEXT = (BASE + str(i) + 'Ev' for i in (2, 3, 4))
DISPATCH = '__ZN15OSMetaClassBase8DispatchE5IORPC'
MAX_ENTRIES = 512


def _apple(path, identical=False):
    data = d._apple(APPLE_REPO, 'show', d.APPLE + ':' + path)
    if identical:
        need(checked(d.BASE/path) == data, 'review changes to ' + path)
    return data


def _source():
    need(d._apple(APPLE_REPO, 'rev-parse', 'HEAD', 'HEAD^{tree}').decode().splitlines() ==
         [d.APPLE, d.APPLE_TREE], 'wrong Apple source checkout')
    profile = tomllib.loads(checked(d.UPSTREAM/'profiles/os/macos-27.3-26C5035r/profile.toml',
                                   p.PROFILE).decode())['os']
    need(profile['xnu_revision'] == d.APPLE and profile['target'] == 'macosx' and
         profile['darwin'] == '25.5.0', 'unexpected XNU target')
    script = checked(d.UPSTREAM/'scripts/build-xnu-4k-baseline.sh',configure.SCRIPT)
    need(b'XNU_TARGET_DEFINE=-DXNU_TARGET_OS_OSX' in script and
         b'SDKROOT="${XNU_SDKROOT:-iphoneos}"' in script, 'unexpected platform recipe')
    for path in ('config/Makefile', 'config/generate_symbolset_plist.sh', 'libkern/libkern/c++/OSMetaClass.h'):
        _apple(path,True)
    kxld = _apple('libkern/kxld/kxld_sym.c',True)
    need(SPECIAL.encode() in kxld and DISPATCH.encode() in kxld, 'missing public KXLD rule')
    loader = 'libkern/c++/OSKext.cpp'
    lines = _apple(loader).splitlines(keepends=True)
    current = checked(d.BASE/loader)
    for start,end in ((5016,5024),(6665,6678),(7245,7247),(9566,9668)):
        need(b''.join(lines[start-1:end]) in current, 'review OSKext dependency rules')
    declarations, versions = {}, {}
    for group in BUNDLES:
        info = plistlib.loads(_apple(f'config/System.kext/PlugIns/{group}.kext/Info.plist',True))
        bid = info['CFBundleIdentifier']
        need(bid == 'com.apple.kpi.' + group.lower() and info['CFBundleVersion'] == '###KERNEL_VERSION_LONG###',
             'wrong Apple KPI template')
        versions[bid] = info['OSBundleCompatibleVersion']
        symbols = declarations[bid] = {}
        data = _apple(f'config/{group}.arm64.MacOSX.exports',True)
        for line in data.decode().splitlines():
            if not line.startswith('_'):
                continue
            name,sep,target = line.partition(':')
            need(name not in symbols and '*' not in name and (not sep or target.startswith('_')),
                 'ambiguous platform declaration')
            symbols[name] = target if sep else name
    return profile, versions, declarations


def _prototypes(private):
    """Match exact declaration text only. Do not infer a newer consumer's calling convention."""
    hits = {}
    for path in HEADERS:
        apple, actual = _apple(path).decode(), checked(d.BASE/path).decode()
        for name in sorted(private):
            pattern = r'(?m)^[a-zA-Z0-9_\s*]+\b' + re.escape(name[1:]) + r'\s*\([^;{}]*\);'
            found = re.findall(pattern,apple)
            if found:
                need(name not in hits and len(found) == 1 and actual.count(found[0].strip()) == 1,
                     'ambiguous or changed private declaration')
                hits[name] = (path,digest(found[0].strip().encode()))
    need(hits.keys() == private, 'missing private function declaration')
    return dict(headers=dict(Counter(x[0] for x in hits.values())), count=len(hits), sha256=canonical(hits))


def _declaration_delta(plist, selected):
    """Hash the nine unchanged sets and require an all-or-none declaration delta.

    The normalized comparison exists only in memory. No replacement metadata,
    symbol list, linker input or authorization is emitted.
    """
    recorded = {}
    groups = []
    incoming = set()
    for group in plist['SymbolsSets']:
        bid = group['CFBundleIdentifier']
        need(bid not in recorded, 'duplicate KPI group')
        recorded[bid] = 0
        unchanged = []
        for record in group['Symbols']:
            name = record.get('SymbolName')
            if name not in selected.get(bid,()):
                unchanged.append(record)
                continue
            need(record == {'SymbolName':name} and name not in incoming, 'unexpected KPI alias or duplicate')
            incoming.add(name)
            recorded[bid] += 1
        groups.append(dict(group,Symbols=sorted(unchanged,key=canonical)))
    norm = dict(plist,SymbolsSets=sorted(groups,key=lambda s:s['CFBundleIdentifier']))
    need(canonical(norm) == BASELINE, 'unrelated KPI metadata or version changed')
    expected = set().union(*selected.values())
    need(not incoming or incoming == expected, 'incomplete platform declaration set')
    return dict(unrelated_metadata_sha256=BASELINE, symbol_sets=len(recorded),
                new_exact_declarations=len(incoming), required_declarations=len(expected))


def _consumers(stock, source, native, modules, meta, versions, declarations, darwin):
    prior, old = p.sec.kpi_sets(source)
    actual, local = p.sec.kpi_sets(native)
    exported = native.symbols()[0]
    chosen = p.sec.closure(meta,p.ROOTS['apfs'])
    deps = p.sec.dependencies(meta,chosen,actual)
    need(all(r['stock_version_ok'] and r.get('m1_kpi_version_ok',True) for r in deps),
         'incompatible direct dependency')
    edges = [r for r in deps if 'm1_kpi_version_ok' in r]
    required = defaultdict(set)
    unlisted, groups, libraries, by_group = set(), {}, {}, {}
    for bid in versions:
        need(prior[bid]['OSBundleCompatibleVersion'] == actual[bid]['OSBundleCompatibleVersion'] ==
             meta[bid]['OSBundleCompatibleVersion'] == versions[bid] and
             prior[bid]['CFBundleVersion'] == meta[bid]['CFBundleVersion'] == '27.3.0' and
             actual[bid]['CFBundleVersion'] == darwin, 'KPI version identity')
        specs = declarations[bid]
        selected = set()
        for consumer,image in modules.items():
            libs = p.sec.libraries(meta[consumer])
            if bid not in libs:
                continue
            selected_here = image.symbols()[1] & old[bid].keys() & specs.keys()
            for name in selected_here:
                need(specs[name] == old[bid][name] == name and name in exported and
                     local[bid].get(name,name) == name, 'missing or aliased native provider')
                required[name].add(consumer)
            selected.update(selected_here)
            libraries.setdefault(consumer,{})[bid] = libs[bid]
        by_group[bid] = selected
        absent = selected-local[bid].keys()
        unlisted.update(absent)
        unresolved = {name for name,target in specs.items() if target not in exported}
        need(not unresolved & selected, 'selected platform export is unresolved')
        groups[bid] = dict(stock_version=prior[bid]['CFBundleVersion'], native_version=darwin,
                           compatible_version=versions[bid], declared_minima=sorted(
                               {r['required'] for r in edges if r['provider']==bid}),
                           platform_lines=len(specs), selected=len(selected),
                           selected_names_sha256=canonical(sorted(selected)), unlisted=len(absent),
                           unselected_lines_without_target=len(unresolved),
                           unique_unresolved_targets=len({specs[k] for k in unresolved}),
                           of_which_aliases=sum(k != specs[k] for k in unresolved))
    need(canonical(sorted(required)) == PROFILE_SET and len(required) == 176,
         'different consumer requirements')
    # Account also for new gaps outside the reviewed platform declarations.
    local_check = p._inputs(stock,meta,native,chosen)
    need(canonical(sorted(unlisted)) == local_check['undeclared_kpi_sha256'],
         'unreviewed native KPI gap')
    delta = _declaration_delta(native.plist('__LINKINFO','__symbolsets'),by_group)
    need(delta['new_exact_declarations'] + len(unlisted) == len(required), 'nonexplicit coverage')
    needed = {k:sorted(v) for k,v in required.items()}
    return required, dict(groups=groups, declaration_delta=delta, versions_checked=len(deps), kpi_edges=len(edges),
                          direct_requirements=libraries, required_by_consumer_sha256=canonical(needed),
                          selected_unique=len(required), consumer_symbol_pairs=sum(map(len,required.values())),
                          unlisted=len(unlisted), missing_externals=local_check['missing_strong'])


def _classes(required):
    table = {}
    for name in required:
        if '_RESERVED' not in name:
            continue
        match = re.match(r'__ZN([0-9]+)',name)
        need(match is not None, 'unexpected reserved symbol')
        ident = name[4:match.end()+int(match[1])]
        table[name] = '__ZTV' + ident
    need(len(table) == 160 and len(set(table.values())) == 9, 'unreviewed primary tables')
    return table


def _definitions(image, wanted):
    """Resolve the external N_SECT definition, excluding duplicate local names."""
    offset,n,strings,length = struct.unpack_from('<4I',image.data,image.commands[2])
    _,_,start,size = image.segments['__LINKEDIT']
    need(start <= offset <= offset+16*n <= start+size and
         start <= strings <= strings+length <= start+size, 'unbounded external names')
    data = memoryview(image.data)[offset:offset+16*n]
    resolved = {}
    for idx,kind,sect,_,value in struct.iter_unpack('<IBBHQ',data):
        if kind != 0x0f:
            continue
        need(idx < length and 0 < sect <= len(image.sections), 'external name bounds')
        pos = strings+idx
        name = image.data[pos:image.data.index(0,pos,strings+length)].decode()
        if name in wanted:
            need(name not in resolved, 'duplicate external definition')
            resolved[name] = value
    need(resolved.keys() == wanted and len(set(resolved.values())) == len(wanted),
         'missing or aliased definitions')
    return resolved


def _observations(kernel, collection, classes, required, modules=None):
    names = _definitions(kernel, set(required) | set(classes.values()) | {DISPATCH})
    tables = {t:names[t] for t in set(classes.values())}
    ordered = sorted(tables.values())
    lo, hi = ordered[0], ordered[-1]+8*MAX_ENTRIES
    primary, refs = {}, {}
    by_value = {names[t]:t for t in set(required)|{DISPATCH}}
    owner = p.cc.spans(modules)[1] if modules else None
    for slot,target,auth,attrs in p.cc.chains(collection,8 if owner else 7,{}):
        if lo <= slot < hi and slot-ordered[bisect_right(ordered,slot)-1] < 8*MAX_ENTRIES:
            primary[slot] = target,auth,attrs
        if owner and target in by_value:
            bid,seg = owner(slot,8)
            if bid:
                need(seg == '__DATA_CONST' and auth == 1, 'unexpected dependency location')
                refs[slot] = by_value[target], bid, auth,attrs
    targets = p.cc.symbol_names(kernel,{x[0] for x in primary.values()})
    result = {}
    for name,address in tables.items():
        entries = []
        # Skip the two Itanium ABI header words. Require a terminator and
        # bound all referenced slots to the owning constant-data range.
        for i in range(2, MAX_ENTRIES):
            slot = address+8*i
            if slot not in primary:
                break
            va,n,_,_ = kernel.segments['__DATA_CONST']
            need(va <= address <= slot <= va+n-8, 'vtable bounds')
            target,auth,attrs = primary[slot]
            entries.append((targets.get(target,set()),auth,attrs))
        else:
            raise ValueError('unterminated primary vtable')
        need(entries, 'empty primary vtable')
        result[name] = entries
    return result, refs, names


def _compare(before, after, classes):
    need(before.keys() == after.keys() == set(classes.values()), 'class selection mismatch')
    sizes, named, unknown, resolved = {}, 0, 0, {}
    for table in sorted(before):
        old,new = before[table],after[table]
        need(len(old) == len(new), 'primary vtable length differs')
        sizes[table] = len(old)
        for idx,(left,right) in enumerate(zip(old,new),2):
            need(left[1:] == right[1:], 'vtable authenticated pointer attributes differ')
            if not left[0]:
                # A stripped stock name is still unknown. Only the observed
                # D1/D0 destructor positions may be reported this way.
                expected = '__ZN' + table[5:] + ('D1Ev' if idx == 2 else 'D0Ev')
                need(idx in (2,3) and right[0] == {expected}, 'unexplained unnamed vtable target')
                unknown += 1
                continue
            common = left[0] & right[0]
            need(common, 'vtable target name differs')
            named += 1
            for name in common & classes.keys():
                if classes[name] == table:
                    need(name not in resolved, 'duplicate class reserve slot')
                    resolved[name] = idx
    need(resolved.keys() == classes.keys(), 'unresolved class reserve slot')
    return dict(primary_tables=sizes, contiguous_targets=sum(sizes.values()), same_named_targets=named,
                unnamed_stock_destructors=unknown, reserved_positions=len(resolved),
                reserved_positions_sha256=canonical(resolved))


def _bindings(refs, required, classes):
    """Derive the reviewed LP64 case from original adjacent entries; never rewrite any target."""
    consumers, sites = defaultdict(set), {}
    counts = Counter()
    for slot,(target,bid,auth,attrs) in refs.items():
        if target == DISPATCH:
            continue
        need(bid in required[target] and target != SPECIAL, 'unexpected selected binding')
        consumers[target].add(bid)
        counts['reserved_direct' if target in classes else 'private_direct'] += 1
        sites[slot] = refs[slot]
        if target == PREV:
            need(refs.get(slot+8,())[:2] == (DISPATCH,bid) and refs.get(slot+16,())[:2] == (NEXT,bid),
                 'unconfirmed base-class dispatch arrangement')
            consumers[SPECIAL].add(bid)
            sites[slot+8] = refs[slot+8]
            counts['stock_dispatch_between_reserves'] += 1
    need(consumers == required and len(sites) == sum(counts.values()), 'incomplete consumer coverage')
    return sites, dict(**counts, selected_sites=len(sites), dispatch_consumers=len(consumers[SPECIAL]),
                       same_name_reserved=len(classes)-1,
                       private_consumer_pairs=sum(len(required[k]) for k in required.keys()-classes.keys()))


def _verify_sites(sites, linked, expected, slide):
    count = 0
    for slot,(name,_,auth,attrs) in sites.items():
        need(linked.get(slot+slide) == (expected[name],auth,attrs), 'fileset binding or attribute drift')
        count += 1
    return count


def _staged(path, sha, stock, native, meta, chosen, sites, names, initializer):
    kc = p._image(path,sha,12)
    members,_ = p._members(stock,kc,meta,p._metadata(kc),'apfs',chosen,initializer)
    embedded = members[p.cc.KERNEL]
    p._entry(kc,embedded,native)
    defined = _definitions(embedded,names.keys())
    need(all(defined[k] == p.cc.mapped(v,native,embedded) for k,v in names.items()),
         'native symbol identity differs after placement')
    slide = p.cc.LINK-stock.segments['__TEXT'][0]
    linked = {a:(v,auth,attrs) for a,v,auth,attrs in p.cc.chains(kc,8,{}) if a-slide in sites}
    return _verify_sites(sites,linked,defined,slide)


def audit(noctf, sha256, *, fileset=None, fileset_sha256=None):
    need((fileset is None) == (fileset_sha256 is None), 'missing fileset or digest')
    initializer = p._locks()
    profile,versions,declarations = _source()
    stock = p._image(p.STOCK,p.sec.KC_SHA,12)
    native = p._image(noctf,sha256,2)
    source = p.sec.Mach(stock.data,stock.files[p.cc.KERNEL][1],2)
    meta = p._metadata(stock)
    chosen = p.sec.closure(meta,p.ROOTS['apfs'])
    modules = {bid:p.sec.Mach(stock.data,stock.files[bid][1],11) for bid in chosen if bid in stock.files}
    required, inputs = _consumers(stock,source,native,modules,meta,versions,declarations,profile['darwin'])
    classes = _classes(required)
    headers = _prototypes(required.keys()-classes.keys())
    before,refs,_ = _observations(source,stock,classes,required,modules)
    after,_,names = _observations(native,native,classes,required)
    tables = _compare(before,after,classes)
    sites, bindings = _bindings(refs,required,classes)
    staged = None
    if fileset is not None:
        staged = _staged(fileset,fileset_sha256,stock,native,meta,chosen,sites,names,initializer)
    return dict(status='HOLD', observation='STATIC_CONSUMER_COMPARISON', apple=d.APPLE,
                xnu_version=profile['xnu_version'], stock_sha256=p.sec.KC_SHA, native_sha256=sha256,
                fileset_sha256=fileset_sha256, inputs=inputs, private_declarations=headers, vtables=tables,
                source_bindings=bindings, fileset_bindings_matched=staged,
                private_semantics='UNVERIFIED', new_kpi_authorization=False,
                prelink_admission_changed=False, runtime_checked=False, signature_validated=False,
                boot_demonstrated=False, pid1='HOLD', physical_handoff='HOLD')


def historical():
    folder,sha = p.HISTORY['apfs']
    return audit(folder/p.NATIVE,p.fi.HISTORY['noctf'][1],fileset=folder/'kernel.macho',fileset_sha256=sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--historical',action='store_true')
    parser.add_argument('--noctf',type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--fileset',type=Path)
    parser.add_argument('--fileset-sha256')
    args = vars(parser.parse_args())
    try:
        if args.pop('historical'):
            need(all(v is None for v in args.values()),'historical mode takes no inputs')
            result = historical()
        else:
            need(args['noctf'] and args['sha256'],'native input and independent digest required')
            result = audit(**args)
    except (ValueError, TypeError, KeyError, IndexError, OSError, struct.error, OverflowError) as exc:
        print(json.dumps(dict(status='INVALID_EVIDENCE',reason=str(exc),physical_handoff='HOLD')))
        return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
