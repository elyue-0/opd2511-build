"""Read-only, pinned 26C5035r service declarations and historical trace comparison.

A static binding is not an executed call.  An interface registration is not a
published service.  Nothing here admits a fileset or starts a guest.
"""
from collections import Counter
import json
import sys

from . import kpi, prelink as p, private_abi as strict
from .derive import ROOT, LAB, checked, digest, need
from platform_lab import volatile

BATCH = LAB / 'enforced' / strict.RUN
CASE = BATCH / 'mapping-00xaopgp/apfs'
CANDIDATE = '413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af'
ROW = '3050ffae7696f5479ab1945c31c7b7445a2259f454e21bbb272bdd2db334418c'
SUMMARY = 'fb183c3da511810ed1ce9fe89f14027c971be2142d740cffd7aea6632a1c0546'
MAP = '12398f31376190b761dff55af50ea7d4f89af8772fea2a49e1eb413476ddf855'
REVIEW = 'd25e8c1f1a416e474d318802f39f5c1a5191a78b19421e47a0682461638f96a5'
STANDALONE = 'cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121'
OLD_DIR, LEGACY = p.HISTORY['apfs']
STRICT_TRACE = '5rt9skmo'
NEW_TRACE = '8ptae97v'
TRACES = {
    NEW_TRACE:'23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa',
    STRICT_TRACE:'117c970624429a86649412d15c6f16c834d36a770a8c400ba88f0e4f94b92dde',
    '6_b7wuta':'3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578',
    'ljj0hj6t':'83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2',
    'mcuwef85':'a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881',
    'ukjspwvx':'f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d',
}
KERNEL = p.cc.KERNEL
CA, I4 = p.DROPPED
APPLE, AMFI = p.sec.ROOTS
APFS = strict.APFS
REGISTER = {
    CA:('_core_analytics_hub_register',), I4:('_image4_v2_interface_register',),
    APPLE:('_img4_interface_register',), AMFI:('_amfi_interface_register','_amfi_core_entitlements_register')
}
# Tuple order: class, provider, matching property, value, client, required, stock direct dependents.
DECLARATIONS = {
    CA:('CoreAnalyticsHub','IOResources','IOResourceMatch','IOKit','CoreAnalyticsUserClient','Root',19),
    I4:('Image4','IOPlatformDevice','IONameMatch','defaults','Image4UserClient','Local-Root',4),
    APPLE:('AppleImage4','IOPlatformDevice','IONameMatch','defaults','AppleImage4UserClient','Local-Root',4),
    AMFI:('AppleMobileFileIntegrity','IOResources','IOResourceMatch','IOBSD',
          'AppleMobileFileIntegrityUserClient','Root',14),
}
# Only direct library declarations involving the four providers. No inferred dynamic use.
EDGES = {(APFS,I4):11, (AMFI,I4):9, (I4,APPLE):9, (AMFI,APPLE):0, (AMFI,CA):2, (APFS,CA):2}


def _catalogue(meta, chosen):
    return {(bid,key):entry for bid in chosen
            for key,entry in meta[bid].get('IOKitPersonalities',{}).items()}


def _declarations(stock, emitted, chosen):
    original = _catalogue(stock, chosen)
    result = _catalogue(emitted, chosen)
    all_entries = _catalogue(stock, stock)
    expected = {k:v for k,v in original.items() if k[0] not in p.DROPPED}
    need(len(original) == 19 and len(result) == 17 and result == expected and
         stock[p.EMPTY]['IOKitPersonalities'] == {} and 'IOKitPersonalities' not in emitted[p.EMPTY],
         'unexpected catalogue delta')
    services = {}
    for bid,(cls,provider,key,match,user,required,total) in DECLARATIONS.items():
        declaration = {'CFBundleIdentifier':bid, 'IOClass':cls, 'IOMatchCategory':cls,
                       'IOPersonalityPublisher':bid, 'IOProviderClass':provider,
                       key:match, 'IOUserClientClass':user}
        publishers = [k for k,v in all_entries.items()
                      if (v.get('CFBundleIdentifierKernel') or v.get('CFBundleIdentifier')) == bid
                      or v.get('IOClass') == cls]
        literal_clients = sum(v.get('IOProviderClass') == cls for v in all_entries.values())
        clients = sorted(k for k,v in stock.items() if bid in p.sec.libraries(v))
        direct = sorted(set(clients) & set(chosen))
        need(publishers == [(bid,cls)] and original[bid,cls] == declaration and not literal_clients and
             stock[bid]['OSBundleRequired'] == required and len(clients) == total and
             direct == sorted(src for src,dst in EDGES if dst == bid), 'unexpected declaration for '+bid)
        for source in [stock,emitted]:
            need(source[bid].get('AppleSecurityExtension') is (True if bid != CA else None) and
                 p.sec.libraries(source[bid]) == p.sec.libraries(stock[bid]),
                 'security classification or libraries changed')
        services[bid] = dict(declaration=declaration, required=required,
                             retained=(bid,cls) in result, apple_security_extension=bid != CA,
                             direct_stock_clients=len(clients), direct_selected_clients=direct,
                             direct_libraries=p.sec.libraries(stock[bid]),
                             exact_provider_class_consumers=literal_clients)
    need([b for b in emitted if '_NativePrelinkEarlySecurityInit' in emitted[b]] == [AMFI],
         'unexpected explicit initializer owner')
    return dict(selected_personalities=len(original), retained=len(result),
                removed_empty_dictionary=p.EMPTY, services=services)


def _images(kc, selected):
    return {bid:p.sec.Mach(kc.data,off,2 if bid == KERNEL else 11)
            for bid,(_,off) in kc.files.items() if bid in selected}


def _bindings(kc, members):
    _,owner = p.cc.spans(members)
    symbols = {bid:m.symbols() for bid,m in members.items() if bid in {*REGISTER,APFS}}
    expected = {bid:set() for bid in REGISTER}
    routed = Counter()
    for (client,provider),count in EDGES.items():
        imports = symbols[provider][0] & symbols[client][1]
        need(len(imports) == count, 'unexpected direct external count')
        expected[provider].update(imports)
        routed.update((client,provider,name) for name in imports)
    expected[KERNEL] = {name for names in REGISTER.values() for name in names}
    targets = {}
    for module,names in expected.items():
        for name,address in kpi._definitions(members[module],names).items():
            need(address not in targets and owner(address)[0] == module, 'aliased target')
            targets[address] = (module,name)
    slots = {}
    register = Counter()
    for slot,target,auth,attrs in p.cc.chains(kc,8,{}):
        client,seg = owner(slot,8)
        if client == KERNEL or client not in members:
            continue
        dest = owner(target)[0]
        if dest in REGISTER and dest != client:
            need(target in targets and targets[target][1] in symbols[client][1], 'unnamed dependency slot')
            routed[client,dest,targets[target][1]] -= 1
        elif dest == KERNEL and target in targets:
            name = targets[target][1]
            need(name in REGISTER[client] and name in symbols[client][1] and
                 seg == '__DATA_CONST' and auth == 1, 'unexpected registration slot')
            register[client,name] += 1
        else:
            continue
        key = (client,seg,slot-members[client].segments[seg][0])
        need(key not in slots, 'duplicate binding')
        slots[key] = (*targets[target],auth,attrs)
    need(not any(routed.values()) and register == Counter((b,n) for b in REGISTER for n in REGISTER[b]),
         'different dependency or registration routing')
    return slots


TRUST = '_trust_cache_runtime_init'
EARLY = ('_ConfigureIOKit',REGISTER[APPLE][0],REGISTER[AMFI][0],TRUST,'_StartIOKitMatching','_bsd_init')
PANIC = ('_ConfigureIOKit',TRUST,'_panic')
INTERFACES = ('_img4if','_amfi')
MESSAGES = ('Security policy loaded: AppleImage4 hooks (AppleImage4)',
            'Security policy loaded: Apple Mobile File Integrity (AMFI)')


def _defaults(kernel, legacy):
    flags = p.fi.native.FLAGS
    symbols = p.abi.named(kernel,flags)
    base,_,pos,size = kernel.segments['__DATA_CONST']
    offsets = [symbols[name]-base for name in flags]
    need(len(set(offsets)) == len(flags) == 3 and all(0 <= o <= size-4 and not o%4 for o in offsets),
         'policy field placement')
    values = [int.from_bytes(kernel.data[pos+o:pos+o+4],'little') for o in offsets]
    need(values == ([1,0,0] if legacy else [1,1,1]), 'policy cohort mismatch')
    return values


def _stages(advance, stages):
    recorded = advance['stages']
    need(advance['stop'] == recorded[-1] == stages[-1] and
         tuple(s for s in recorded if s in EARLY or s == '_panic') == stages,
         'missing, extra or reordered recorded checkpoint')
    need(set(advance['interfaces']) == {TRUST,stages[-1]} and
         advance['interfaces'][TRUST] == advance['interfaces'][stages[-1]] and
         set(advance['interfaces'][TRUST]) == set(INTERFACES), 'interface observation drift')


def _ownership(registers, pointers, owner):
    for bid in (APPLE,AMFI):
        row = registers[REGISTER[bid][0]]
        need(owner(int(row['x30'],16)-4,4) == (bid,'__TEXT_EXEC') and
             owner(int(row['x0'],16),8) == (bid,'__DATA_CONST'), 'wrong registration provenance')
    need(pointers['_img4if'] == registers[REGISTER[APPLE][0]]['x0'] and
         owner(int(pointers['_amfi'],16),8) == (KERNEL,'__DATA_CONST'), 'unexpected interface residence')


def _trace(suffix, members):
    is_set = suffix != STRICT_TRACE
    legacy = suffix not in (NEW_TRACE, STRICT_TRACE)
    stages = EARLY if is_set else PANIC
    expected = LEGACY if legacy else (CANDIDATE if is_set else STANDALONE)
    folder = ROOT.parent/'build-ci/chain'/('test-'+suffix)
    row = p._json(folder/'result.json',TRACES[suffix])

    def record(name):
        return p._json(folder/name,p._pin(row['files'][name]))

    advance = record('advance.json')
    need(advance == row['advance'] and row['kernel_sha256'] == expected and
         row['fileset'] is is_set and row['synthetic_fixture'] is False and
         row['uefi_used'] is row['adt_supplied'] is row['secure_dt_input_match'] is True and
         advance['status'] == row['status'] == ('QEMU_BSD_INIT_ENTRY' if is_set else 'HOLD') and
         row['boot_demonstrated'] is advance['boot_demonstrated'] is False and
         row['physical_handoff'] == advance['physical_handoff'] == 'HOLD', 'incompatible trace')
    _stages(advance, stages)
    tree = volatile._parse(checked(folder/'qemu.adt',p._pin(row['files']['qemu.adt'])))
    need(set(tree['/defaults']) == {'vmm-present'}, 'other defaults input')
    symbols = p.abi.named(members[KERNEL], (*stages,*INTERFACES))
    registers = {stage:record(stage+'.json') for stage in stages}
    need(all(int(registers[s]['pc'],16) == symbols[s] for s in stages), 'checkpoint PC mismatch')
    for stage,pointers in advance['interfaces'].items():
        translations = record(stage+'-translations.json')
        descriptors = {}
        for key in INTERFACES:
            value = p.abi.replay_read(translations,key,symbols[key],8,descriptors,
                                      p.abi.RAM+row['guest_ram_bytes'])
            need(hex(value) == pointers[key], 'contradictory interface sample')
    ramlog = record(TRUST+'-ramlog.json')
    tail = ramlog['msgbuf_tail']
    need(ramlog['stage'] == TRUST and all(tail.count(msg) == int(is_set) for msg in MESSAGES),
         'early policy log mismatch')
    pointers = advance['interfaces'][TRUST]
    result = dict(result_sha256=TRACES[suffix], kernel_sha256=expected,
                  initial_values=_defaults(members[KERNEL],legacy), guest_ram_bytes=row['guest_ram_bytes'],
                  adt_nodes=len(tree), defaults_node_present=True, recorded_order=stages,
                  interface_samples_replayed=4, matched_policy_messages=2 if is_set else 0)
    if is_set:
        _ownership(registers,pointers,p.cc.spans(members)[1])
        result.update(registration_owners=[APPLE,AMFI], img4if_equals_apple_image4_argument=True,
                      amfi_pointer_owner=KERNEL, both_present_at_trust_init_and_bsd_entry=True)
    else:
        panic = advance['panic']
        need(len(members) == 1 and pointers == dict.fromkeys(INTERFACES,'0x0') and
             panic['file'] == 'kern_trustcache.c' and panic['line'] == 592 and
             panic['text'] == 'image4 interface not available @kern_trustcache.c:592',
             'standalone evidence mismatch')
        result.update(panic=panic['text'], both_absent_at_trust_init_and_panic=True)
    return result


def _source():
    provenance,_ = strict._evidence()
    strict._source_scope(provenance)
    checked(ROOT/'platform_lab/volatile.py','8435cfb16baeaeda5e989cb527af8b06eff3e27f7131aa59570dcdd0411d9b4c')
    packer = checked(LAB/'stock'/('XnuPrelink-'+p.KIT)/'fileset_emit.py',
                     'ed98bb6718497e3a05cfaabef318b81bdad78b98260ada5ae89930e141fcda61')
    need(b"entry['CFBundleIdentifier'] not in roots and entry.pop('IOKitPersonalities', None)" in packer,
         'different dependency catalogue rule')
    xnu = strict.STAGE/'xnu'
    for path in ('libsa/bootstrap.cpp','security/mac_base.c','libkern/img4/interface.c',
                 'libkern/coreanalytics/coreanalytics_shim.cpp','osfmk/kern/core_analytics.c'):
        need(checked(xnu/path) == kpi._apple(path), 'source differs from Apple: '+path)
    for path,start,end in [('bsd/kern/kern_trustcache.c',591,593),('osfmk/kern/startup.c',835,872),
                           ('iokit/Kernel/IOService.cpp',1653,1653),('iokit/bsddev/IOKitBSDInit.cpp',119,119)]:
        excerpt = b'\n'.join(checked(xnu/path).splitlines()[start-1:end])
        need(excerpt and excerpt in kpi._apple(path), 'changed source range: '+path)
    v2 = checked(xnu/'libkern/image4/image4_v2.c')
    need(b'image4_v2_interface_register(' in v2 and b'_image4_v2_interface = interface;' in v2 and
         b'img4if' not in v2, 'unreviewed version 2 provider')
    return dict(revision=strict.REVISION,source_sha256=provenance['source_sha256'],
                upstream_xnu=kpi.d.APPLE, prelink_toolkit=p.KIT, local_image4_v2_sha256=digest(v2))


def _review(chosen, address, size):
    review = p._json(strict.REPORT/'fileset-review.json',REVIEW)
    fileset = review['filesets']['apfs']
    claim = dict(entry=KERNEL,native_sha256=strict.KERNEL,kernelcache_sha256=p.sec.KC_SHA)
    need(p._json(CASE/'kernel.map.json',MAP)['inputs'] == claim and
         review['status'] == review['physical_handoff'] == 'HOLD' and
         review['revision'] == strict.REVISION and review['native_sha256'] == strict.KERNEL and
         review['stock_sha256'] == p.sec.KC_SHA and review['report_sha256'] == strict.PINS['result'] and
         review['boot_demonstrated'] is review['user_space_authorized'] is False and
         fileset['members'] == 12 and fileset['mapping_sha256'] == MAP and fileset['sha256'] == CANDIDATE and
         fileset['kernel_policy']['initial_values'] == [1,1,1] and fileset['kernel_policy']['static_match'] and
         fileset['omitted_personalities'] == p.DROPPED and 'omitted_personalities' in review['holds'],
         'unexpected fileset provenance')
    p._record(p._json(CASE/'kernel.json',ROW),p._json(CASE/'summary.json',SUMMARY),
              'apfs',chosen,claim,CANDIDATE,size,strict.REVISION,address)
    standalone = p._json(strict.REPORT/'final_image.json',strict.PINS['final_image'])['products']['standalone']
    need(standalone['sha256'] == STANDALONE and standalone['initial_values'] == [1,1,1] and
         standalone['static_match'] is True, 'standalone product mismatch')
    return review['holds']


def audit():
    address = p._locks()
    sources = _source()
    stock = p._image(p.STOCK,p.sec.KC_SHA,12)
    meta = p._metadata(stock)
    chosen = p.sec.closure(meta,p.ROOTS['apfs'])
    need(len(chosen) == 18 and len(meta) == 391, 'unknown stock closure')
    standalone = p._image(BATCH/'mach.opd2511.standalone',STANDALONE,2)
    need(not standalone.files, 'standalone contains fileset entries')
    old = p._image(OLD_DIR/'kernel.macho',LEGACY,12)
    new = p._image(CASE/'kernel.macho',CANDIDATE,12)
    holds = _review(chosen,address,len(new.data))
    stock_slots = _bindings(stock,_images(stock,new.files))
    catalogue = _declarations(meta,p._metadata(new),chosen)
    cohorts = {STANDALONE:{KERNEL:standalone}}
    for pin,image in ((CANDIDATE,new),(LEGACY,old)):
        emitted = p._metadata(image)
        members,_ = p._members(stock,image,meta,emitted,'apfs',chosen,address)
        need(_declarations(meta,emitted,chosen) == catalogue and _bindings(image,members) == stock_slots,
             'selected declarations or normalized bindings differ')
        cohorts[pin] = members
    traces = {}
    for suffix in TRACES:
        key = {STRICT_TRACE:STANDALONE, NEW_TRACE:CANDIDATE}.get(suffix,LEGACY)
        traces[suffix] = _trace(suffix,cohorts[key])
    edges = [dict(client=client,provider=provider,matched_slots=count)
             for (client,provider),count in sorted(EDGES.items())]
    return dict(status='HOLD', scope='READ_ONLY_SERVICE_COVERAGE', physical_handoff='HOLD',
                review_sha256=REVIEW, prelink_holds=holds, boot_demonstrated=False,
                service_publication='UNVERIFIED', runtime_trust='UNVERIFIED', pid1='HOLD',
                user_space_authorized=False, sources=sources, stock_sha256=p.sec.KC_SHA,
                selected_bundles=len(chosen), selected_executables=len(new.files)-1,
                stock_bundles=len(meta), stock_personalities=len(_catalogue(meta,meta)),
                catalogue=catalogue, dependency_bindings=edges, registration_imports=REGISTER,
                normalized_slots=len(stock_slots), traces=traces,
                strict_fileset_bsd_entry_observed=True, strict_standalone_panic_observed=True,
                matched_omission_pattern=True, isolated_causal_comparison=False)


def main():
    try:
        result = audit()
    except Exception as exc:
        print(json.dumps(dict(status='REJECT',reason=str(exc)),sort_keys=True),file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 2


if __name__ == '__main__':
    sys.exit(main())
