"""New strict-link private KPI comparison against pinned source and export metadata.

This reader uses nlist, bundle and LC_BUILD_VERSION records only. It consumes
the previous KPI and final-image observations rather than executing or decoding
any native method. --restore also reads the A07 volume's deployment commands.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

from . import configure as cfg, derive as d, kpi, native, prelink as p
from .derive import canonical, checked, digest, need

RUN = '52137415235'
REVISION = 'b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7'
KERNEL = '74c1945cf5881438be55d9679e17c8a1116a98a3ec69b048e9ac273c25ec80af'
EVIDENCE = d.ROOT.parent/'round4'
REPORT = EVIDENCE/'main/enforced'/RUN
STAGE = EVIDENCE/'a06/policy_restore/defense-5p4_gy2z'
PINS = {
    'result': '604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5',
    'final_image': '523109e4d3c84f4292ad9735dc4840976c7ca793cab98f72f6c3e20154f0a3e1',
    'kpi-inputs': '3bbaabd32188aff20e5296e9f19c1e2884b7c7c519ae7af633347be5aa2605a6',
}
PREPROCESSED = '5a636aa2ca5b29af7b1aa7729253d9ffd565611125263b9c5a5774df2212edae'
REVIEW = 'a088dabd2a335e3587fdeda2b8e0ed2d06b434c13c35f3446601a7864b37fefb'
VOLUME_READER = '841839ded21e5bb446414c1cec777fcaacb3ee1373606c4834e07242cbeab197'
SOURCES = ('bsd/kern/kern_cs.c', 'bsd/kern/kern_csr.c', 'bsd/vfs/vfs_bio.c',
           'libkern/crypto/corecrypto_aesxts.c')
PRIVATE = 'com.apple.kpi.private'
APFS = 'com.apple.filesystems.apfs'
STORAGE = 'com.apple.iokit.IOStorageFamily'
MACOS, IOS, CATALYST = 1,2,6
SDK = (27 << 16) | (3 << 8)
ENTRY = ('/sbin/launchd','/usr/lib/dyld')


def _evidence():
    job, linked, kpi_inputs = [p._json(REPORT/(k+'.json'),v) for k,v in PINS.items()]
    p.fi._receipt(job,REVISION)
    need(job['bootstrap']['macos_target'] is True and job['phase'] == 'archive' and
         linked['status'] == 'STATIC_EVIDENCE_MATCH' and linked['revision'] == REVISION and
         linked['receipt_sha256'] == PINS['result'] and
         p.fi._product(job,'noctf')[1]['sha256'] == linked['products']['noctf']['sha256'] == KERNEL and
         kpi_inputs['native_sha256'] == KERNEL and kpi_inputs['stock_sha256'] == p.sec.KC_SHA and
         kpi_inputs['inputs']['unlisted'] == 176 and kpi_inputs['status'] == 'HOLD',
         'different build, intake or consumer observation')
    return job['policy_restore'],kpi_inputs['inputs']['groups']


def _commands(data, base=0):
    magic,cpu,_,_,n,length = struct.unpack_from('<6I',data,base)
    pos,end = base+32,base+32+length
    need((magic,cpu) == (0xfeedfacf,0x100000c) and 0 < n <= 256 and end <= len(data),
         'invalid arm64 Mach-O')
    versions = {}
    for _ in range(n):
        need(pos+8 <= end,'short load command')
        cmd,size = struct.unpack_from('<II',data,pos)
        need(8 <= size <= end-pos and not size%8,'malformed load command')
        if cmd == 0x32:
            need(size >= 24,'short build version')
            platform,minimum,sdk,count = struct.unpack_from('<4I',data,pos+8)
            need(size == 24+count*8 and platform not in versions and 0 < minimum <= sdk,
                 'invalid or duplicate platform version')
            versions[platform] = (minimum,sdk)
        elif cmd in (0x24,0x25,0x2f,0x30):
            raise ValueError('legacy version declaration requires review')
        pos += size
    need(pos == end,'load command extent')
    return versions


def _declarations():
    result = {}
    for part in kpi.BUNDLES:
        data = kpi._apple(f'config/{part}.arm64.MacOSX.exports',True).decode()
        result['com.apple.kpi.'+part.lower()] = {s for s in data.splitlines()
                                                 if s.startswith('_') and ':' not in s}
    return result


def _export_metadata(m,required):
    """Check record strength, section and descriptor. No instruction inspection."""
    start,n,so,size = struct.unpack_from('<4I',m.data,m.commands[2])
    _,_,first,count = struct.unpack_from('<4I',m.data,m.commands[11])
    _,_,lo,extent = m.segments['__LINKEDIT']
    need(first+count <= n and lo <= start <= start+16*n <= lo+extent and
         lo <= so < so+size <= lo+extent,'invalid external symbol table')
    sec = list(m.sections)
    entries = p.cc.section_locations(m)[1:]
    seen,addresses = {},set()
    for idx in range(first,first+count):
        off,kind,section,flags,va = struct.unpack_from('<IBBHQ',m.data,start+16*idx)
        need(off < size,'symbol name bounds')
        key = m.data[so+off:m.data.index(0,so+off,so+size)].decode()
        if key not in required:
            continue
        need(0 < section <= len(sec) and key not in seen and va not in addresses, 'ambiguous provider')
        place = sec[section-1]
        first_va,span,_ = entries[section-1]
        need((place,kind,flags) == (('__TEXT_EXEC','__text'),15,0) and
             first_va <= va < first_va+span and va%4 == 0,'changed provider class')
        addresses.add(va)
        seen[key] = (place,kind,flags)
    need(seen.keys() == required,'missing selected provider')
    return canonical(seen)


def _exports(stock,source,previous,current,groups):
    meta = p._metadata(stock)
    chosen = set(p.sec.closure(meta,p.ROOTS['apfs']))
    old_names = p.sec.kpi_sets(source)[1]
    declared = _declarations()
    selected = {bid:set() for bid in declared}
    old_ext,new_ext = previous.symbols()[0],current.symbols()[0]
    removed = old_ext-new_ext
    need(len(removed) == 11 and not new_ext-old_ext and not removed & source.symbols()[0] and
         previous.plist('__LINKINFO','__symbolsets') == current.plist('__LINKINFO','__symbolsets'),
         'unexpected export or declaration change')
    consumers = {}
    direct = all_modules = 0
    for bid,(_,offset) in stock.files.items():
        if bid == p.cc.KERNEL:
            continue
        module = p.sec.Mach(stock.data,offset,11)
        _,strong,weak = module.symbols()
        need(not removed & (strong|weak),'removed provider has a declared consumer')
        all_modules += 1
        if bid not in chosen:
            continue
        row = meta[bid]
        libs = p.sec.libraries(row)
        if PRIVATE in libs:
            direct += 1
        for group in declared.keys() & libs.keys():
            intersection = strong & old_names[group].keys() & declared[group]
            selected[group].update(intersection)
            if group != PRIVATE or not intersection:
                continue
            need(row['CFBundleSupportedPlatforms'] == ['MacOSX'] and row['DTPlatformName'] == 'macosx' and
                 row['DTPlatformVersion'] == row['LSMinimumSystemVersion'] == '27.3' and
                 row['DTSDKBuild'] == row['DTPlatformBuild'] == '26C5035p' and
                 not _commands(stock.data,offset), 'consumer platform declaration changed')
            consumers[bid] = dict(private_imports=len(intersection),private_minimum=libs[group],
                                  bundle_version=row['CFBundleVersion'],required=row['OSBundleRequired'],
                                  supported_platforms=row['CFBundleSupportedPlatforms'],
                                  minimum_system=row['LSMinimumSystemVersion'],sdk_build=row['DTSDKBuild'],
                                  sdk_name=row['DTSDKName'],member_build_version=None)
    need(all_modules==369 and direct==9 and {k:v['private_imports'] for k,v in consumers.items()} ==
         {p.AMFI:11,APFS:5,STORAGE:1}, 'different consumer set')
    for group,required in selected.items():
        need(canonical(sorted(required)) == groups[group]['selected_names_sha256'], 'KPI name drift')
    symbols = set.union(*selected.values())
    identity = {_export_metadata(m,symbols) for m in (source,previous,current)}
    need(len(identity)==1 and len(symbols)==176,'selected metadata differs')
    need(_commands(source.data,source.base) == {MACOS:(SDK,SDK)} and
         _commands(current.data) == _commands(previous.data) == {IOS:(27<<16,27<<16)},
         'unexpected deployment profile')
    return selected[PRIVATE],dict(all_stock_modules=all_modules,selected_export_records=len(symbols),
        export_classes_sha256=identity.pop(), symbols_old=len(old_ext),symbols_new=len(new_ext),
        retired_exports=len(removed), retired_strong_or_weak_users=0, symbol_sets_changed=False,
        stock_kernel_deployment='macOS 27.3', native_kernel_deployment='iOS 27.0',
        selected_private_dependencies=direct, selected_private_consumers=consumers)


def _functions(source,name):
    return re.findall(r'(?ms)^'+re.escape(name[1:])+r'\([^;{}]+?^\{.*?^}\n',source)


def _source_scope(provenance):
    old,strict = d.inventory(d.BASE), d.inventory(STAGE/'xnu')
    headers = {'EXTERNAL_HEADERS/TrustCache/'+file.name:digest(checked(file))
               for file in (STAGE/'verified_headers/TrustCache').glob('*.h')}
    need(canonical(old) == d.FROZEN and len(headers)==5 and canonical(headers)==native.HEADERS and
         canonical(old|headers) == provenance['base_sha256'] and
         canonical(strict|headers) == provenance['source_sha256'] and
         canonical(strict) == p._json(Path(__file__).with_name('restored.json'),d.RESTORED)['tree'],
         'local source reproduction does not match Apple job')
    native.generated(STAGE/'obj')
    flags = cfg.flags(STAGE/'obj/bsd/DEVELOPMENT')
    for key in (*cfg.MANDATORY,'CONFIG_SUPPLEMENTAL_SIGNATURES','CONFIG_CSR','CONFIG_CSR_FROM_DT'):
        need(flags.count('-D'+key)==1,'required reviewed policy flag unavailable')
    loader = 'libkern/c++/OSKext.cpp'
    restriction = b''.join(kpi._apple(loader).splitlines(keepends=True)[9815:9855])
    need(restriction in checked(STAGE/'xnu'/loader) and restriction in checked(d.BASE/loader),
         'private provider restriction changed')
    return checked(STAGE/'kern_cs.c.i',PREPROCESSED).decode()


def _contracts(selected,pp):
    need(len(selected)==16,'unexpected private API scope')
    headers = kpi._prototypes(selected)
    signatures = {}
    counts = Counter()
    for path in SOURCES:
        apple = kpi._apple(path).decode()
        old,strict = checked(d.BASE/path).decode(),checked(STAGE/'xnu'/path).decode()
        for name in selected:
            original = _functions(apple,name)
            if not original:
                continue
            need(name not in signatures and original == _functions(old,name) == _functions(strict,name),
                 'native private implementation drift')
            signatures[name] = canonical(original)
            if path != d.CS:
                counts[{'bsd/kern/kern_csr.c':'device_tree_policy', 'bsd/vfs/vfs_bio.c':'storage_attribute',
                        'libkern/crypto/corecrypto_aesxts.c':'storage_provider'}[path]] += 1
                continue
            body, = original
            effective, = _functions(pp,name)
            if '#if !CONFIG_ENFORCE_SIGNED_CODE' in body:
                need(re.fullmatch(r'\s*(?:return 0;)?\s*',effective.split('{',1)[1].rsplit('}',1)[0]),
                     'mandatory controls require review')
                counts['mandatory_enforcement'] += 1
            elif '#if CONFIG_SUPPLEMENTAL_SIGNATURES' in body:
                need(any(key in effective for key in ('ubc_cs_blob_get_supplement','vnode_lock')),
                     'supplementary metadata path unavailable')
                counts['supplemental_metadata'] += 1
            elif name == '_cs_vm_supports_4k_translations':
                need('return 0;' in body and 'return 0;' in effective, 'unreviewed translation capability')
                counts['translation_capability_not_advertised'] += 1
            else:
                need('proc_getcsflags' in body and 'proc_getcsflags' in effective,'unexpected process query')
                counts['process_flag_query'] += 1
    need(signatures.keys()==selected and counts==dict(mandatory_enforcement=3,supplemental_metadata=4,
         translation_capability_not_advertised=1,process_flag_query=2,device_tree_policy=1,
         storage_attribute=1,storage_provider=4),'private ABI classification drift')
    return dict(implementation_names=len(signatures),source_bodies_sha256=canonical(signatures),
                source_identity='pinned Apple, historical M1 and enforced source',headers=headers,
                source_categories=counts,preprocessor_scope='offline locked BSD configuration',
                stock_27_3_runtime_semantics='UNVERIFIED')


def _slices(blob):
    need(len(blob)>=48 and struct.unpack_from('>2I',blob)==(0xcafebabe,2),'wrong universal binary')
    end,versions = 48,[]
    for i,subtype in enumerate((0x80000002,0x8000000c)):
        cpu,sub,start,size,align = struct.unpack_from('>5I',blob,8+20*i)
        need((cpu,sub,align)==(0x100000c,subtype,14) and end<=start and
             start%16384==0 and 32<=size<=len(blob)-start,'slice bounds')
        end = start+size
        need(struct.unpack_from('<I',blob,start+8)[0]==sub,'architecture mismatch')
        fields = _commands(memoryview(blob)[start:end])
        need(MACOS in fields and fields.keys()<={MACOS,CATALYST} and
             all(pair[1]==SDK for pair in fields.values()),'deployment metadata changed')
        versions.append(fields)
    need(end==len(blob) and versions[0]==versions[1],'trailing data or slice disagreement')
    return versions


def _closure(records):
    pending = [ENTRY[0]]
    result = set()
    while pending:
        path = pending.pop()
        if path in result:
            continue
        result.add(path)
        for kind,dependency in records[path]['imports']:
            if dependency in records:
                pending.append(dependency)
            else:
                need(kind=='weak','absent required image')
    need(ENTRY[1] in result and len(result)==60,'different PID 1 dependency set')
    return result


def _restore():
    from root_path import volume
    checked(Path(volume.__file__),VOLUME_READER)
    graph = p._json(EVIDENCE/'a07/review-full.json',REVIEW)
    records = graph['images']
    need(graph['build']=='26C5035r' and len(records)==215,'different recovery graph')
    launch = _closure(records)
    minima = {'all':Counter(),'pid1':Counter()}
    catalyst = Counter()
    with volume.open_tree() as (tree,_):
        plist = tree.plist(volume.VERSION)
        need((plist['ProductName'],plist['ProductVersion'],plist['ProductBuildVersion']) ==
             ('macOS','27.3','26C5035r'),'different restore product')
        for path,r in records.items():
            node = tree.find(path)
            need(node is not None and node.identifier==r['inode'] and node.size==r['bytes'],
                 'recovery image identity changed')
            for fields in _slices(tree.read(path,node,binary=True)):
                if path in ENTRY:
                    need(fields=={MACOS:(SDK,SDK)},'different initial executable deployment')
                minimum = fields[MACOS][0]
                version = f'{minimum>>16}.{(minimum>>8)&255}.{minimum&255}'
                for scope in (('all','pid1') if path in launch else ('all',)):
                    minima[scope][version] += 1
                    catalyst[scope] += int(CATALYST in fields)
    need(minima['pid1']=={'27.3.0':118,'15.0.0':2} and sum(minima['all'].values())==430,
         'changed user image requirements')
    return dict(build=graph['build'],macos_sdk='27.3',initial_programs=list(ENTRY),
                initial_requirements='macOS 27.3 on both slices',macos_minimum_by_slice=minima,
                additional_catalyst_declarations=catalyst,matching_slice_pairs=len(records))


def audit(*,restore=False):
    provenance,groups = _evidence()
    stock = p._image(p.STOCK,p.sec.KC_SHA,12)
    source = p.sec.Mach(stock.data,stock.files[p.cc.KERNEL][1],2)
    previous = p._image(p.HISTORY['apfs'][0]/p.NATIVE,p.fi.HISTORY['noctf'][1],2)
    current = p._image(d.LAB/'enforced'/RUN/p.NATIVE,KERNEL,2)
    selected,exports = _exports(stock,source,previous,current,groups)
    contracts = _contracts(selected,_source_scope(provenance))
    return dict(status='HOLD', observation='ENFORCED_SOURCE_AND_EXPORT_METADATA',run=RUN,revision=REVISION,
                apple=d.APPLE, native_sha256=KERNEL, receipt_sha256=PINS['result'],
                source_sha256=provenance['source_sha256'], exports=exports, contracts=contracts,
                restore_metadata=_restore() if restore else None, authorization_inferred=False,
                code_signature_qualified=False, runtime_checked=False, boot_demonstrated=False,
                pid1='HOLD',physical_handoff='HOLD')


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--restore',action='store_true')
    try:
        result = audit(**vars(args.parse_args()))
    except (ImportError,ValueError,TypeError,KeyError,IndexError,OSError,struct.error,OverflowError) as exc:
        print(json.dumps(dict(status='INVALID_EVIDENCE',reason=str(exc),physical_handoff='HOLD')))
        return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
