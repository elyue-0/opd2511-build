"""Read-only 26C5035r prelink intake. Never produces, signs or loads an image.

Use --historical to replay the fixed two-root and five-root negative controls.
For a fresh receipt, supply the independent revision and A12 report SHA-256 plus
the intake JSON and three plaintext paths. The optional output audit requires BOTH directories
and independent digests for both filesets and their common symbol map.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys
import tomllib

from m1.kernel_audit import BLOCK, WINDOW, _boot_tcr
from . import final_image as fi
from .derive import ROOT, LAB, UPSTREAM, canonical, checked, digest, need

# Existing offline parsers still use top-level module names. Restore the search
# path immediately and fail if the import resolves outside this checkout.
sys.path.insert(0, str(ROOT / 'offline'))
try:
    import check_candidate as cc
    import check_security_kc as sec
    import stack_abi as abi
finally:
    sys.path.pop(0)

PARSERS = {
    cc: '17b321b3dd61b0a992e832372ee3e69fe8c72de8b1b5163dfadb8e8748e32baa',
    sec: 'cb3ab5ea454dddcc4d0e9b2871a573d7df51d8ff7b528437c18049de6f8d906b',
    abi: '7c25abc89e1dd1c04a034d06e4ea73bde229e7b9645dc9d40274f63a67d65662',
}
STOCK = LAB / 'stock/ipsw/26C5035r/kernelcache.decompressed'
KIT = 'dde468a0dc0b9b876c60a4697f8a761c9fd59ddf'
KIT_SHA = '63d3bc227ff88013e6998257b1bfbb78bad29f34dc972f7208cd2649fcfa1f4a'
PROFILE = '6b1c6b053d768fb5a7d992f713fe115195f7d6cc4eb6bb922802fe423bfbbe80'
MATCHER = '92454ffd2835401495a52e9cee39d2088e4c59521fc6fce7c4f7c3e1211804c2'
NATIVE = fi.MACH + '.noctf'
AMFI = sec.ROOTS[1]
ZLIB = 'com.apple.AppleFSCompression.AppleFSCompressionTypeZlib'
ROOTS = dict(pair=sec.ROOTS, apfs=sec.ROOTS+('com.apple.filesystems.apfs', 'com.apple.iokit.IOStorageFamily', ZLIB))
DROPPED = ['com.apple.iokit.CoreAnalyticsFamily', 'com.apple.security.Image4']
EMPTY = 'com.apple.iokit.IOCryptoAcceleratorFamily'
HISTORY = dict(pair=(LAB/'stock/pair-1weyw4v7', 'b39c768e3f0b8ceb76217f20a0820198826b93f4c16253545a8c2a5646982497'),
               apfs=(LAB/'root-prelink/apfs-w08yv6tg', '8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8'))
OLD_MAP = 'cedff0c9aef1f415e5efde906f1d47f812cbbe079cda8f9f92b150cf2badea62'
OLD_REV = '8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971'


def _json(path, pin=None):
    def unique(items):
        out = dict(items)
        need(len(items) == len(out), 'duplicate JSON key')
        return out

    def reject(_):
        raise ValueError('unexpected JSON number')
    raw = checked(path, pin)
    return json.loads(raw.decode(), object_pairs_hook=unique, parse_constant=reject, parse_float=reject)


def _pin(value):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'independent SHA-256 required')
    return value


def _image(path, pin, kind):
    data = fi._read(path)
    need(digest(data) == _pin(pin), 'wrong bytes for ' + path.name)
    return sec.Mach(data, 0, kind)


def _locks():
    for module, sha in PARSERS.items():
        source = ROOT / 'offline' / (module.__name__ + '.py')
        need(Path(module.__file__).resolve() == source, 'unexpected offline parser')
        checked(source, sha)
    kit = LAB / 'stock' / ('XnuPrelink-' + KIT)
    paths = sorted([*kit.glob('*.py'), *kit.glob('fixtures/**/*.json')])
    hashes = {p.relative_to(kit).as_posix(): digest(checked(p)) for p in paths}
    need(digest(json.dumps(hashes, sort_keys=True).encode()) == KIT_SHA, 'tool or fixture drift')
    spec = tomllib.loads(checked(UPSTREAM/'profiles/os/macos-27.3-26C5035r/profile.toml', PROFILE).decode())
    pre = spec['kernel']['prelink']
    bid, address = pre['early_security_init'].split('=')
    need(spec['ipsw']['build'] == '26C5035r' and bid == AMFI and
         pre['kernelcache_sha256'] == sec.KC_SHA and set(ROOTS['apfs']) <= set(pre['roots']) and
         Path(pre['kernel']).name == NATIVE, 'stock profile mismatch')
    return address


def _metadata(kc):
    plist = kc.plist('__PRELINK_INFO', '__info')
    need(plist['_PrelinkKCID'] == kc.uuid.bytes, 'fileset UUID mismatch')
    return sec.unique(plist['_PrelinkInfoDictionary'], 'CFBundleIdentifier')


def _inputs(stock, meta, native, chosen):
    """Check each consumer against its own declared providers, not the union."""
    original = sec.Mach(stock.data, stock.files[cc.KERNEL][1], 2)
    old_sets, old_names = sec.kpi_sets(original)
    sets, names = sec.kpi_sets(native)
    ke, me = original.symbols()[0], native.symbols()[0]
    deps = sec.dependencies(meta, chosen, sets)
    need(all(row['stock_version_ok'] and row.get('m1_kpi_version_ok', True) for row in deps),
         'unsatisfied bundle version')
    modules = {}
    for bid in chosen:
        row = meta[bid]
        if row.get('OSKernelResource'):
            need(bid in sets and bid in old_sets and bid not in stock.files, 'KPI set mismatch')
            continue
        va, off = stock.files[bid]
        m = modules[bid] = sec.Mach(stock.data, off, 11)
        need(m.uuid.bytes == row['OSBundleUUID'] and row['_PrelinkKmodInfo'] and
             va == m.segments['__TEXT'][0] == row['_PrelinkExecutableLoadAddr'] & sec.MASK and
             row['CFBundleExecutable'] == Path(row['_PrelinkExecutableRelativePath']).name,
             'stock member identity mismatch')
        if bid in sec.ROOTS:
            need(row['AppleSecurityExtension'] is True, 'security extension declaration')
        if bid == ZLIB:
            driver = row['IOKitPersonalities'][bid]
            need(row['OSBundleRequired'] == 'Root' and driver['IOProviderClass'] == 'IOResources' and
                 driver['IOResourceMatch'] == 'IOBSD' and
                 driver['com.apple.AppleFSCompression.providesType4'] is True, 'root decompressor')
    results, unlisted, imports = {}, set(), set()
    for bid, image in modules.items():
        libs = sec.libraries(meta[bid])
        direct = {k: modules[k].symbols()[0] for k in libs if k in modules}
        kpi = {s:t for k in libs for s,t in names.get(k, {}).items()}
        old = {s:t for k in libs for s,t in old_names.get(k, {}).items()}
        _, strong, weak = image.symbols()
        item = sec.summarize(strong, me, ke, kpi, old, direct)
        need(not item['absent_m1_external_and_dependencies'] and not item['alias_disagreements'],
             'missing strong provider or changed alias ' + bid)
        regs = sec.REGISTRATION.get(bid, [])
        need(set(regs) <= strong & me, 'registration dependency missing')
        imports.update(strong)
        unlisted.update(item['m1_unlisted'])
        results[bid] = dict(uuid=str(image.uuid), version=meta[bid]['CFBundleVersion'],
                            strong=len(strong), weak=len(weak), registration=regs,
                            strong_imports_sha256=canonical(sorted(strong)),
                            kpi_unlisted=len(item['m1_unlisted']),
                            unlisted_sha256=canonical(item['m1_unlisted']))
    return dict(closure=chosen, executable=results, version_edges=len(deps), kpi_sets=len(chosen)-len(modules),
                strong_unique=len(imports), missing_strong=0, undeclared_kpi_unique=len(unlisted),
                undeclared_kpi_by_stock_set={bid:len(unlisted & old_names[bid].keys()) for bid in chosen
                                             if bid in old_names and unlisted & old_names[bid].keys()},
                undeclared_kpi_sha256=canonical(sorted(unlisted)))


def _pairing(mapping, stock, native, chosen):
    """Independently require the exact named source and destination of every mapped address."""
    need(mapping['method'] == 'symbol-names' and mapping['matcher_version'] == 8 and
         mapping['matcher_signature'] == MATCHER and mapping['conflicts'] == [], 'unreviewed map')
    missing = mapping['missing']
    refs = Counter(bid for row in missing.values() for bid in row['referrers'])
    functions, data = mapping['functions'], mapping['data']
    need(not set(chosen).intersection(refs) and
         len(set(functions) | set(data) | set(missing)) == len(functions)+len(data)+len(missing) and
         mapping['stats'] == dict(kext_targets=len(functions)+len(data)+len(missing),
                                  functions_matched=len(functions), data_matched=len(data), missing=len(missing),
                                  conflicts={}, missing_by_referrer=dict(refs)), 'incomplete selected map')
    def sections(m):
        return [(a, a+n, ','.join(key)) for key,(a,n,_) in
                zip(m.sections, cc.section_locations(m)[1:], strict=True)]

    def locate(s, x):
        return next((name for a,b,name in s if a <= x < b), '?')

    source = sec.Mach(stock.data, stock.files[cc.KERNEL][1], 2)
    old, new = sections(source), sections(native)
    rows = functions | data
    left = cc.symbol_names(source, {int(k,16) for k in rows})
    right = cc.symbol_names(native, {int(v['native'],16) for v in rows.values()})
    for key, rec in rows.items():
        a, b = int(key,16), int(rec['native'],16)
        need(key == hex(a) and rec['native'] == hex(b) and rec['how'] == 'symbol' and
             rec['name'] in left[a] & right[b], 'unverified symbol mapping')
        if key in functions:
            need(rec['addend'] == 0 and locate(old, a).split(',')[0] in
                 ('__TEXT_EXEC', '__TEXT_BOOT_EXEC', '__KLD') and
                 locate(new, b).split(',')[0] in ('__TEXT_EXEC', '__KLD'), 'unexpected code mapping')
        else:
            need(rec['sections'] == [locate(old,a), locate(new,b)], 'unexpected data mapping')
    return dict(named_targets=len(rows), missing_outside_closure=len(missing))


def _record(row, summary, role, chosen, claim, candidate, count, revision, address):
    need(row['format'] == 'MH_FILESET' and row['inputs'] == claim and row['closure'] == chosen and
         row['matcher_signature'] == MATCHER and row['matcher_version'] == 8 and row['reference_sha256'] is None and
         row['native_link_address'] == row['collection_base'] == hex(cc.LINK) and
         row['statistics']['page_size'] == row['page_size'] == 4096 and
         row['personalities_dropped'] == DROPPED and row['early_security_init'] == {AMFI:address},
         'profile, root or input mismatch')
    need(row['mapping_complete'] is row['candidate_written'] is True and
         row['runtime_qualified'] is row['loadable'] is row['allow_missing'] is False and
         row['missing'] == row['stubbed'] == {} and row['stub_symbol'] is None and
         row['native_original_branches'] == [] and row['statistics']['native_original_branches_rebound'] == 0,
         'incomplete mapping or unsupported runtime claim')
    expected = dict(status='MAPPED_ONLY', revision=revision, native_sha256=claim['native_sha256'],
                    stock_sha256=sec.KC_SHA, kit=KIT, root_count=len(ROOTS[role]), rc=0, missing_sites=0,
                    owners=0, mapping_complete=True, candidate_written=True, candidate_sha256=candidate,
                    boot_demonstrated=False)
    if role == 'apfs':
        expected.update(roots=list(ROOTS[role]), closure_count=len(chosen), extra_dropped=[],
                        candidate_bytes=count, added_closure=sorted(set(ROOTS[role][2:]) |
                                                                  {'com.apple.driver.AppleEffaceableStorage'}))
    need(canonical(summary) == canonical(expected) and row['candidate_sha256'] == candidate and
         row['candidate_bytes'] == count < WINDOW-BLOCK, 'summary or candidate drift')


def _entry(kc, embedded, native):
    need(embedded.uuid == native.uuid and int(embedded.description['flags'], 16) & 0x80000000 and
         struct.unpack_from('<I', kc.data, embedded.base+32)[0] == 25 and
         next(iter(embedded.segments)) == '__TEXT' and embedded.symbols() == native.symbols() and
         sec.kpi_sets(embedded) == sec.kpi_sets(native), 'embedded kernel or KPI drift')
    pcs, tcrs = [], []
    for image in (native, embedded, kc):
        off = cc.load_command(image, 5)
        need(struct.unpack_from('<III', image.data, off-4) == (288, 6, 68), 'arm64 thread state')
        pcs.append(struct.unpack_from('<Q', image.data, off+264)[0])
        if image is kc:
            continue
        syms = abi.named(image, {'__start', '_start_first_cpu', '_arm_init'})
        base, _, start, size = image.segments['__TEXT_EXEC']
        need(syms['__start'] == pcs[-1] and all(base <= v < base+size for v in syms.values()),
             'cold entry points outside text')
        insn, = struct.unpack_from('<I', image.data, start+pcs[-1]-base)
        need(insn>>26 == 5 and pcs[-1]+4*cc.signed(insn & 0x3ffffff,26) == syms['_start_first_cpu'],
             'unexpected entry branch')
        tcrs.append(_boot_tcr(image.data, start+syms['_start_first_cpu']-base, start+size)[0])
    need(pcs[1] == pcs[2] == cc.mapped(pcs[0],native,embedded) and tcrs[0] == tcrs[1],
         'entry or bootstrap TCR changed')


def _cold_entry(native, embedded, expected):
    """Check the exact entry and all resolved cold targets after fileset relocation."""
    from bootstrap_trace import linked_stacks as ls

    def inspect(image, symbols):
        va, size, start, length = image.segments['__TEXT_EXEC']

        def read(key, n):
            offset = symbols[key]-va
            need(0 <= offset <= min(size, length)-n, 'cold entry outside file-backed text')
            return image.data[start+offset:start+offset+n]

        return ls.normalize(read('__start', 4)+read(ls.FIRST, 1048), symbols)

    src, dst = (abi.named(image, ls.SYMBOLS) for image in (native, embedded))
    need(dst == {k: cc.mapped(v, native, embedded) for k, v in src.items()},
         'cold symbol differs from segment translation')
    before, after = inspect(native, src), inspect(embedded, dst)
    need(before == expected and before.keys() == after.keys() and
         all(v == after[k] for k, v in before.items() if k != 'linked_sha256'),
         'cold evidence changed on relocation')
    return after


def _embedded(embedded, output, origin):
    loc = cc.section_locations(embedded)[1:]
    sections = {key:(a,a+n) for key,(a,n,_) in zip(embedded.sections, loc, strict=True)}
    start, end = sections[fi.STARTUP]
    text, limit = sections[fi.TEXT]
    pointers = {(*fi.STARTUP,s-start):((*fi.TEXT,t-text),auth,attrs) for s,(t,auth,attrs) in output.items()
                if start <= s < end and text <= t < limit}
    observed = fi._observations(embedded, sections, pointers)
    expected = dict(origin['checks'])
    need(expected.pop('non_diagnostic_role') is True and observed['checks'] == expected and
         observed['initial_values'] == origin['initial_values'] and
         observed['dependencies'] == origin['dependencies'], 'embedded policy differs from input')
    return dict(initial_values=observed['initial_values'], dependencies=observed['dependencies'],
                failed=sorted(k for k,v in observed['checks'].items() if not v),
                static_match=all(observed['checks'].values()), startup_registered=expected['startup_registered'])


def _members(stock, kc, meta, selected, role, chosen, address):
    need(set(chosen) == selected.keys() and sec.closure(selected, ROOTS[role]) == chosen and
         kc.files.keys() == {b for b in chosen if b in stock.files} | {cc.KERNEL}, 'closure drift')
    members = {bid:sec.Mach(kc.data,off,2 if bid == cc.KERNEL else 11) for bid,(_,off) in kc.files.items()}
    layout = cc.member_layout(kc,stock,chosen,members,meta,selected)
    slide = cc.LINK-stock.segments['__TEXT'][0]
    for bid in chosen:
        changes = set(layout['prelink_details'][bid]['changed_properties'])
        if bid not in members:
            need(not changes, 'KPI metadata drift')
            continue
        source = sec.Mach(stock.data,stock.files[bid][1],11)
        need(source.symbols() == members[bid].symbols(), 'KEXT symbol identity drift')
        allowed = {'_PrelinkExecutableLoadAddr','_PrelinkExecutableSourceAddr','_PrelinkKmodInfo'}
        if bid == AMFI:
            need(selected[bid]['_NativePrelinkEarlySecurityInit'] & sec.MASK == int(address,16)+slide,
                 'initializer differs from reviewed profile')
            allowed.add('_NativePrelinkEarlySecurityInit')
        if bid in DROPPED or bid == EMPTY:
            need('IOKitPersonalities' not in selected[bid] and
                 bool(meta[bid]['IOKitPersonalities']) == (bid in DROPPED), 'personality drift')
            allowed.add('IOKitPersonalities')
        need(changes == allowed, 'unreviewed metadata difference ' + bid)
    # The packer may place XNU over a suffix of the unselected stock modules.
    # Prove every changed excluded span intersects the replacement XNU code.
    code = [members[cc.KERNEL].segments[k][2:] for k in ('__TEXT_EXEC','__KLD')]
    overwritten = []
    for bid in stock.files.keys()-kc.files.keys():
        original = sec.Mach(stock.data, stock.files[bid][1], 11)
        pos, size = original.segments['__TEXT_EXEC'][2:]
        if stock.data[pos:pos+size] != kc.data[pos:pos+size]:
            need(any(pos < start+n and start < pos+size for start,n in code),
                 'changed excluded code outside embedded XNU')
            overwritten.append(bid)
    layout['overwritten'] = sorted(overwritten)
    need(layout['residual']['__TEXT_EXEC']['same_as_stock'] and
         len(overwritten) == layout['excluded_exec_other'] and
         max(off+fs for _,_,off,fs in kc.segments.values()) == len(kc.data),
         'unexpected residual executable or trailing data')
    return members, layout


def _check_targets(diffs, member, output, embedded):
    if not diffs:
        return False
    slot = abi.page_import(member)
    names = abi.named(embedded, {'_PAGE_SHIFT_CONST', '_unixnu_kernel_stack_shift'})
    need(diffs == [dict(owner=AMFI, slot=hex(slot), expected=['_PAGE_SHIFT_CONST'],
                        actual=['_unixnu_kernel_stack_shift'])] and
         output[slot] == (names['_unixnu_kernel_stack_shift'],0,0), 'unknown mapping discrepancy')
    # Preserve the discrepancy as a hold. This validator does not authorize a
    # substitution even when its placement matches the old stack ABI report.
    return True


def _output(role, folder, pin, map_pin, stock, meta, native, origin, chosen, revision, address):
    need(folder.is_dir() and not folder.is_symlink(), 'staging directory required')
    kc = _image(folder/'kernel.macho',pin,12)
    need(digest(fi._read(folder/NATIVE)) == origin['sha256'], 'staged native input differs')
    row, summary = (_json(folder/name) for name in ('kernel.json','summary.json'))
    mapping = _json(folder/'kernel.map.json',_pin(map_pin))
    claim = dict(entry=cc.KERNEL,native_sha256=origin['sha256'],kernelcache_sha256=sec.KC_SHA)
    need(mapping['inputs'] == claim and row['collection_slide'] == hex(cc.LINK-stock.segments['__TEXT'][0]),
         'map or collection origin')
    _record(row,summary,role,chosen,claim,pin,len(kc.data),revision,address)
    pairing = _pairing(mapping,stock,native,chosen)
    members, layout = _members(stock,kc,meta,_metadata(kc),role,chosen,address)
    embedded = members[cc.KERNEL]
    _entry(kc,embedded,native)
    stats = {key:{} for key in ('fileset','native','stock')}
    records, output = cc.check_chains(kc,stock,native,members,mapping,stats)
    split = cc.check_split(native,embedded,records,output)
    policy = _embedded(embedded,output,origin)
    if 'cold_start' in origin:
        policy['cold_start'] = _cold_entry(native, embedded, origin['cold_start'])
    stack = _check_targets(stats['ordinary_map_differences'], members[AMFI], output, embedded)
    emitted = row['statistics']
    need(stats['native']['records'] == len(records) == emitted['native_chain_sites'] and
         stats['kext_sites'] == emitted['kext_chain_sites_kept'] and
         stats['retargeted'] == emitted['kext_pointers_rebound'] and
         all(part['page_size'] == 16384 for part in stats['fileset']['segments'].values()) and
         stats['fileset']['records'] == len(records)+stats['kext_sites'] == len(output),
         'file chain count or page geometry mismatch')
    expected = {'kind_'+k:v for k,v in split['by_kind'].items() if k not in ('2','13')}
    need(emitted['native_split_relocations'] == dict(expected,pointers=len(records)),
         'reported split records differ')
    return dict(sha256=pin, bytes=len(kc.data), uuid=str(kc.uuid), members=len(members),
                mapping_sha256=map_pin, **pairing, kernel_policy=policy, stack_import_difference=stack,
                ordinary_map_differences=len(stats['ordinary_map_differences']),
                chain_slots=len(output), native_slots=len(records), kext_slots=stats['kext_sites'],
                kext_retargeted=stats['retargeted'], split_records=split['total'],
                registered_closure_exact=True, residual_text=layout['residual']['__TEXT_EXEC'],
                excluded_stock_code_members=layout['excluded_exec_intact_count'],
                replaced_by_embedded_text=layout['overwritten'],
                omitted_personalities=DROPPED, holes=layout['unmapped_gaps'])


def _review(path, origin, revision, outputs, map_sha256, *, history=False):
    address = _locks()
    stock = _image(STOCK, sec.KC_SHA, 12)
    native = _image(path, origin['sha256'], 2)
    meta = _metadata(stock)
    if outputs is not None:
        need(set(outputs) == set(ROOTS) and outputs['pair'][1] != outputs['apfs'][1], 'both stages required')
        _pin(map_sha256)
    else:
        need(map_sha256 is None, 'mapping without outputs')
    inputs, results, holds = {}, {}, set()
    if history:
        holds.add('historical_control')
    if not origin['static_match']:
        holds.add('native_policy')
    for role, roots in ROOTS.items():
        chosen = sec.closure(meta, roots)
        inputs[role] = _inputs(stock,meta,native,chosen)
        if inputs[role]['undeclared_kpi_unique']:
            holds.add('declared_kpi_incomplete')
        if outputs is not None:
            folder, pin = outputs[role]
            ret = results[role] = _output(role, folder, pin, map_sha256, stock, meta, native,
                                          origin, chosen, revision, address)
            if not ret['kernel_policy']['static_match']:
                holds.add('embedded_policy')
            if ret['stack_import_difference']:
                holds.add('stack_import_difference')
            if ret['residual_text']['nonzero']:
                holds.add('unowned_stock_executable_bytes')
            if ret['omitted_personalities']:
                holds.add('omitted_personalities')
    return dict(status='HOLD' if holds else 'STATIC_MATCH_ONLY', holds=sorted(holds), revision=revision,
                scope='historical_control' if history else 'plaintext_static_review',
                native_sha256=origin['sha256'], native_failed=origin['failed'], stock_sha256=sec.KC_SHA,
                kit_sha256=KIT_SHA, profile_sha256=PROFILE, inputs=inputs, filesets=results,
                fileset_created=False, signature_validation='NOT_PERFORMED', runtime_abi='NOT_TESTED',
                code_signature_qualified=False, legacy_chain_admitted=False, boot_demonstrated=False,
                user_space_authorized=False, physical_handoff='HOLD', pid1='HOLD')


def historical():
    path, pin = fi.HISTORY['noctf']
    origin = fi.audit(LAB/path, expected_sha256=pin, mode='noctf')
    result = _review(LAB/path, origin, OLD_REV, HISTORY, OLD_MAP, history=True)
    need(result['status'] == 'HOLD' and not origin['static_match'] and all(
        not row['kernel_policy']['static_match'] for row in result['filesets'].values()), 'bad historical control')
    return result


def _intake(info, report, revision, report_sha256):
    """Bind the A12 transcript to this cold receipt. Never open an archive."""
    need(info['status'] == 'ENCRYPTED_PACKAGES_MATCH' and info['report_written'] is True and
         info['revision'] == report['revision'] == revision and info['report_sha256'] == report_sha256 and
         info['decrypted'] is info['plaintext_verified'] is info['user_space_authorized'] is False and
         info['code_signature_qualified'] is False and info['runtime_trust'] == 'UNVERIFIED' and
         info['physical_handoff'] == 'HOLD' and set(info['products']) == set(fi.ROLES),
         'intake or native receipt mismatch')
    _pin(info['metadata_sha256'])
    run, attempt = info['run_id'], info['attempt']
    need(all(type(v) is int and 0 < v < (1 << 63) for v in (run,attempt)), 'intake run identity')
    artifacts = info['artifacts']
    need(set(artifacts) == {'status','link','prelink'} and
         len({v['id'] for v in artifacts.values()}) == len({v['digest'] for v in artifacts.values()}) == 3,
         'intake package identity')
    for kind, member in artifacts.items():
        need(member['name'] == f'opd2511-enforced-{kind}-{run}-{attempt}' and
             re.fullmatch('sha256:[0-9a-f]{64}', member['digest']), 'different build attempt')
    encrypted = set()
    for mode in fi.ROLES:
        product = info['products'][mode]
        row, plain = fi._product(report,mode)
        evidence = {k:product[k] for k in ('sha256','bytes')}
        key = 'prelink_encrypted_sha256' if mode == 'noctf' else 'encrypted_sha256'
        need(canonical(evidence) == canonical(plain) and product['encrypted_sha256'] == _pin(row[key]),
             'intake product mismatch')
        encrypted.add(row[key])
    need(len(encrypted) == 3, 'repeated product')
    return dict(run_id=run, attempt=attempt, metadata_sha256=info['metadata_sha256'])


def review(paths, report, *, intake, revision, report_sha256, outputs=None, map_sha256=None, cold_stacks=False):
    """Validate a fresh three-product receipt, then plaintext KC inputs and optional output pair."""
    _pin(report_sha256)
    provenance = _intake(_json(Path(intake)), _json(Path(report),report_sha256), revision, report_sha256)
    bundle = fi.bundle(paths,report,revision,report_sha256=report_sha256,cold_stacks=cold_stacks)
    need(bundle['status'] == 'STATIC_EVIDENCE_MATCH' and revision != OLD_REV and
         bundle['products']['noctf']['sha256'] != fi.HISTORY['noctf'][1], 'strict native intake required')
    if outputs is not None:
        need(map_sha256 != OLD_MAP and all(pin not in {row[1] for row in HISTORY.values()}
                                           for _,pin in outputs.values()), 'historical pairing is not reusable')
    ret = _review(paths['noctf'],bundle['products']['noctf'],revision,outputs,map_sha256)
    if cold_stacks:
        ret['cold_start'] = bundle['products']['noctf']['cold_start']
    ret['intake'] = provenance
    ret['report_sha256'] = report_sha256
    ret['products'] = {k:v['sha256'] for k,v in bundle['products'].items()}
    return ret


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--historical', action='store_true')
    for key in (*fi.ROLES, 'report', 'intake', *ROOTS):
        parser.add_argument('--'+key, type=Path)
    for key in ('report','map',*ROOTS):
        parser.add_argument('--'+key+'-sha256')
    parser.add_argument('--revision')
    parser.add_argument('--cold-stacks', action='store_true')
    args = vars(parser.parse_args())
    cold = args.pop('cold_stacks')
    try:
        if args.pop('historical'):
            need(not cold and all(v is None for v in args.values()), 'historical mode takes no inputs')
            result = historical()
        else:
            need(all(args[k] for k in (*fi.ROLES,'report','intake','revision','report_sha256')), 'missing native intake')
            stages = {k:(args[k],args[k+'_sha256']) for k in ROOTS}
            values = [x for row in stages.values() for x in row]+[args['map_sha256']]
            if all(v is None for v in values):
                stages = None
            else:
                need(all(values), 'incomplete output pair or missing independent pins')
            result = review({k:args[k] for k in fi.ROLES},args['report'],intake=args['intake'],
                            revision=args['revision'], cold_stacks=cold,
                            report_sha256=args['report_sha256'],outputs=stages,map_sha256=args['map_sha256'])
    except (ValueError, TypeError, KeyError, IndexError, OSError, struct.error, OverflowError) as exc:
        print(json.dumps(dict(status='INVALID_EVIDENCE', reason=str(exc), physical_handoff='HOLD')))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result['status'] == 'HOLD' else 0


if __name__ == '__main__':
    raise SystemExit(main())
