"""Independent read-only MH_EXECUTE checks. A static match never authorizes a launch.

Run python3 -B -m policy_restore.final_image --historical for the four real rejection
controls. For a cold job provide --revision COMMIT --report RESULT_JSON --collection
FILE --standalone FILE --noctf FILE. Use only plaintext unstripped files from the
authorized local build. This audit never unpacks an encrypted image or verifies PAC
execution. Exit 2 records a policy hold and exit 1 indicates invalid evidence.
"""
import argparse
from bisect import bisect_right
import json
import os
from pathlib import Path
import re
import stat
import struct
from zipfile import BadZipFile, ZipFile

from m1.kernel_audit import audit_kernel
from offline.check_fixups import parse, walk
from offline.check_security_kc import Mach
from . import native
from .derive import LAB, RETIRED, canonical, checked, digest, need

MACH = 'mach.development.bcm2837.unstripped'
ROLES = ('collection', 'standalone', 'noctf')
HISTORY = {
    'collection': ('kernel/52076903323/mach.opd2511.collection',
                   '25abfcdba92c31cc04b493962bdf8ad299609452635fc7670a513b31abe468a2'),
    'standalone': ('kernel/52076903323/mach.opd2511.standalone',
                   'f9c8e4f5a2c50b4b5723ebd8371dbcdb6669dfdc74ac52e2d927ad55174e7b71'),
    'entrylog': ('kernel/52109868284/mach.opd2511.entrylog',
                 '08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51'),
    'noctf': ('root-prelink/apfs-w08yv6tg/' + MACH + '.noctf',
              '17e4266d0fde2414db3f6cbe049fa1d4ad83cf7763cac1ccb9f931e3917c9fb2'),
}
TEXT = ('__TEXT_EXEC', '__text')
CONST = ('__DATA_CONST', '__const')
STARTUP = ('__BOOTDATA', '__init_entry_set')
ENTRY = re.compile(rb'___startup_CODESIGNING_entry_cs_init_[0-9]+')
TERMINAL = (b'_opd_bootstrap_log', b'_opd_bootstrap_park', b'_opd_bootstrap_reject')
DISKLESS = (b'_opd2513_', b'_opd_ufs_', b'_native_ufs_', b'_iceland_ufs_', b'_iceland_bootb_',
            b'_iceland_shutdown_', b'_iceland_willshutdown_', b'_native_legacy_display_',
            b'_native_gpu_addon_stage', b'_native_macos_gpu_bundle_vnode_', b'_arm64_platform_idle_',
            b'_native_verified_block_', b'_native_ram_block_')
BSS = {'_armcpu_sleep_last_cpu_off_rc', '_armcpu_sleep_stats', '_armcpu_smp_fail', '_armcpu_smp_step',
       '_armcpu_smp_psci_rc', '_arm64_platform_sleep_hook'}
WORDS = {'_cs_native4k_hash_cache_version': ('__TEXT', '__const'), '_unixnu_kernel_stack_shift': CONST}
OTHER = {
    '_corecrypto_kext_start', '_source_corecrypto14_bootstrap', '_source_pthread_bootstrap',
    '_cs_init', '_cs_system_enforcement', '_cs_process_global_enforcement', '_cs_system_require_lv',
    '_cs_process_enforcement', '_cs_require_lv', '_cs_validate_page', '_ubc_cs_blob_add',
    '_cs_native4k_prepare_measured', '_mac_policy_register', '_img4_interface_register',
    '_image4_v2_interface_register', '_amfi_interface_register', '_amfi_core_entitlements_register',
    '_load_static_trust_cache', '_query_trust_cache', '_csr_check', '_panic', '_PE_parse_boot_argn',
}
REQUIRED = set.union(OTHER, BSS, set(WORDS), {'__ZTV13ArmDTPlatform'}, *native.DISPATCH.values())
SITES = ('_priv_check_cred', '_ubc_cs_blob_add', '_mac_proc_check_launch_constraints',
         '_cs_init', '_cs_validate_page')
# This historical exception fingerprint was independently recorded in trust_inputs.policy.
OLD_PRIV = 'c79fe89a30907a394d16a7ca70509d29d833c0242582d658b854779e8bec63d1'
ACTIONS = '888e1cad9a00a4c8b5a77fa0007fd59d3d8c374e57649d34d1c03168f6f0ead0'


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 32 <= st.st_size <= 256 << 20, 'expected regular kernel image')
        data = f.read(st.st_size + 1)
        need(len(data) == st.st_size and data[:4] == b'\xcf\xfa\xed\xfe', 'expected thin Mach-O bytes')
    return data


def _symbols(m, sections):
    offset, count, strings, size = struct.unpack_from('<4I', m.data, m.commands[2])
    _, _, off, extent = m.segments['__LINKEDIT']
    need(off <= offset <= offset + 16 * count <= strings <= strings + size <= off + extent,
         'symbol tables outside linkedit')
    rows = memoryview(m.data)[offset:offset + 16 * count]
    names = {name.encode(): name for name in REQUIRED}
    keys = list(sections)
    found, starts, diagnostic, excluded = {}, set(), False, False
    for index, kind, section, _, value in struct.iter_unpack('<IBBHQ', rows):
        if kind & 0xe0 or kind & 0x0e != 0x0e:
            continue
        need(index < size and 0 < section <= len(keys), 'symbol index or section')
        raw = m.data[strings + index:m.data.index(0, strings + index, strings + size)]
        key = keys[section - 1]
        if key == TEXT:
            starts.add(value)
        diagnostic |= raw in TERMINAL
        excluded |= raw.startswith(DISKLESS)
        field = names.get(raw)
        if not field and ENTRY.fullmatch(raw):
            field = 'cs_startup'
        if field:
            need(field not in found and sections[key][0] <= value < sections[key][1],
                 'ambiguous or out-of-section dependency ' + field)
            found[field] = (key, value)
    need(found.keys() == REQUIRED | {'cs_startup'}, 'missing final kernel dependencies ' +
         repr(sorted((REQUIRED | {'cs_startup'}) - found.keys())))
    for name, (key, address) in found.items():
        if name in BSS:
            need(key[0] == '__DATA', 'wrong platform provider section')
        else:
            expected = {**WORDS, **dict.fromkeys(native.FLAGS, CONST),
                        '__ZTV13ArmDTPlatform': CONST, 'cs_startup': STARTUP}.get(name, TEXT)
            need(key == expected and address % 4 == 0, 'wrong placement ' + name)
    need(len({found[key] for key in native.FLAGS}) == 3, 'aliased signing globals')
    return found, sorted(starts), dict(symbols=digest(rows), strings=digest(m.data[strings:strings + size]),
                                       diagnostic=diagnostic, excluded=excluded)


def _direct(code, base, wanted):
    """Compare direct call destinations to the documented native dependencies."""
    result = []
    for i, (word,) in enumerate(struct.iter_unpack('<I', code)):
        if word >> 26 == 0x25:
            rel = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
            target = base + (i + rel) * 4
            if target in wanted:
                result.append(wanted[target])
    return result


def _observations(m, sections, pointers):
    found, starts, metadata = _symbols(m, sections)

    def read(name, count):
        sec, value = found[name]
        va, end = sections[sec]
        off = m.sections[sec][0] + value - va
        need(0 < count <= end - value and off + count <= len(m.data), 'unbacked policy range')
        return m.data[off:off + count]

    def integer(name):
        return int.from_bytes(read(name, 4), 'little')

    # osfmk/kern/startup.h defines startup_entry and the numeric subsystem/rank.
    subsystem, rank, _, arg = struct.unpack('<IIQQ', read('cs_startup', 24))
    slot = (*STARTUP, found['cs_startup'][1] - sections[STARTUP][0] + 8)
    target, authenticated, _ = pointers[slot]
    registration = (subsystem == 12 and rank == 0 and arg == 0 and authenticated == 1 and
                    target == (*TEXT, found['_cs_init'][1] - sections[TEXT][0]))
    destinations = {va: name for name, (sec, va) in found.items() if sec == TEXT}
    need(len(destinations) == sum(sec == TEXT for sec, _ in found.values()), 'aliased policy endpoints')
    calls, bodies = {}, {}
    for name in SITES:
        va = found[name][1]
        end = starts[bisect_right(starts, va)]
        code = read(name, end - va)
        bodies[name] = digest(code)
        calls[name] = _direct(code, va, destinations)

    def ordered(name, first, second):
        return [s for s in calls[name] if s in (first, second)] == [first, second]

    controls = calls['_cs_init'].count('_PE_parse_boot_argn')
    checks = dict(
        startup_registered=registration,
        mandatory_defaults=[integer(name) for name in native.FLAGS] == [1, 1, 1],
        native_hash_cache=integer('_cs_native4k_hash_cache_version') == 1,
        stack_shift=integer('_unixnu_kernel_stack_shift') == 14,
        privilege_dispatch=ordered('_priv_check_cred', '_mac_priv_check', '_mac_priv_grant'),
        signature_before_page_derivation=ordered('_ubc_cs_blob_add', '_mac_vnode_check_signature',
                                                 '_cs_native4k_prepare_measured'),
        reviewed_privilege_exception_absent=digest(read('_priv_check_cred', 20)) != OLD_PRIV,
        launch_constraints_no_option_lookup='_PE_parse_boot_argn' not in calls['_mac_proc_check_launch_constraints'],
        restricted_startup_controls=controls == 2,
        startup_failure_dispatch='_panic' in calls['_cs_init'],
        reviewed_compatibility_symbols_absent=not any(token in m.data for token in RETIRED),
        ordinary_path=not metadata['diagnostic'], diskless_scope=not metadata['excluded'])
    sections_sha = {}
    for key in (CONST, STARTUP):
        off, size = m.sections[key]
        sections_sha['/'.join(key)] = digest(m.data[off:off + size])
    text, size = m.sections[TEXT]
    return dict(checks=checks, text_sha256=digest(m.data[text:text + size]), initial_values=[integer(name) for name in native.FLAGS],
                dependencies=len(REQUIRED), startup_control_calls=controls,
                identity=dict(uuid=str(m.uuid), symbols=metadata['symbols'], strings=metadata['strings'],
                              policy_bodies=bodies, sections=sections_sha))


def audit(path, *, expected_sha256=None, mode='collection'):
    """Inspect a real unstripped product independently of any build result."""
    need(mode in HISTORY, 'unknown product role')
    path = Path(path)
    data = _read(path)
    actual = digest(data)
    if expected_sha256 is not None:
        need(actual == expected_sha256, 'independent input digest mismatch')
    collection = mode in ('collection', 'noctf')
    static = audit_kernel(path, require_standalone=not collection)
    need(static['sha256'] == actual and static['undefined'] == 0 and
         bool(static['lc_dyld_chained_fixups_bytes']) == collection, 'wrong link mode or changed file')
    image = Mach(data, 0, 2)
    _, sections, *_ = parse(data)
    stats, pointers = walk(path, collection)
    need(stats['sha256'] == actual and stats['binds'] == 0, 'fixup input drift')
    result = _observations(image, sections, pointers)
    result['checks']['non_diagnostic_role'] = mode in ROLES
    failed = sorted(key for key, ok in result['checks'].items() if not ok)
    return dict(role=mode, sha256=actual, bytes=len(data), failed=failed, **result,
                static_match=not failed, encoding=stats['encoding'], undefined=0,
                expected_digest_checked=expected_sha256 is not None,
                runtime_checked=False, user_space_authorized=False, physical_handoff='HOLD')


def compare(images):
    need(set(ROLES) <= images.keys(), 'missing link product')
    collection, standalone, pre = (images[key] for key in ROLES)
    need(all(images[key]['role'] == key for key in ROLES), 'wrong product assignment')
    return dict(distinct_products=len({images[key]['sha256'] for key in ROLES}) == 3,
                pre_ctf_pair=collection['identity'] == pre['identity'],
                standalone_distinct_uuid=collection['identity']['uuid'] != standalone['identity']['uuid'],
                defaults_agree=collection['initial_values'] == standalone['initial_values'] == pre['initial_values'])


RECEIPT = '74d79937e90027d7855c51e4c48eb7b8b2dafd02d7c9bf2d0763527d6f46915c'
ARCHIVE = Path('/mnt/e/OPD2511/evidence/link-52109868284.zip')


def historical(lab=LAB, archive=ARCHIVE):
    # Only read the pinned public JSON member. No access to the envelopes.
    with ZipFile(archive) as z:
        name = 'm1-evidence/result.json'
        need(z.namelist().count(name) == 1 and z.getinfo(name).file_size == 11743, 'archived receipt')
        record = z.read(name)
    need(digest(record) == RECEIPT, 'archive report changed')
    report = json.loads(record)
    need(report['status'] == 'PASS', 'expected a historical successful link')
    images = {role: audit(Path(lab) / path, expected_sha256=sha, mode=role)
              for role, (path, sha) in HISTORY.items()}
    pair = compare(images)
    need(all(pair.values()), 'historical product relationship changed')
    for mode, image in images.items():
        row, product = _product(report, mode)
        need(row['status'] == 'PASS' and row['build_rc'] == 0 and
             product == {key: image[key] for key in ('bytes', 'sha256')}, 'historical product identity')
        need(not image['static_match'] and image['initial_values'] == [1, 0, 0] and
             image['checks']['ordinary_path'] == (mode != 'entrylog') and image['checks']['startup_registered']
             and image['checks']['signature_before_page_derivation'] and image['checks']['privilege_dispatch'],
             'historical rejection control changed')
    # Replay the real PASS as an admission request. Rejection must happen
    # before any image can qualify, regardless of the builder status string.
    try:
        _receipt(report, report['revision'])
    except ValueError as exc:
        need(str(exc) == 'new cold native build required', 'wrong receipt rejection')
    else:
        raise ValueError('old builder PASS accepted')
    return dict(status='HOLD', scope='frozen rejection controls', products=images, relationships=pair,
                old_receipt_rejected=True,
                builder_status=report['status'], revision=report['revision'], receipt_sha256=RECEIPT,
                user_space_authorized=False, physical_handoff='HOLD')


def _product(report, mode):
    row = report['links']['collection' if mode == 'noctf' else mode]
    return row, row[MACH + ('.noctf' if mode == 'noctf' else '')]


def _cold_record(row, mode):
    return row['prelink_cold_start' if mode == 'noctf' else 'cold_start']


def _receipt(report, revision, *, cold_stacks=False, platform_inputs=False):
    """Necessary provenance only. No receipt alone can yield a positive result."""
    need(re.fullmatch('[a-f0-9]{40}', revision) and report['revision'] == revision, 'revision mismatch')
    need(report['status'] == 'PASS' and report.get('scope') == 'ENFORCED_NATIVE_LINKS_ONLY' and
         report['object_cache_used'] is False and report['entrylog_requested'] is False and
         set(report['links']) == {'collection', 'standalone'}, 'new cold native build required')
    need(report['physical_handoff'] == report['pid1'] == 'HOLD' and
         report['boot_demonstrated'] is report['code_signature_qualified'] is False and
         report['runtime_trust'] == 'UNVERIFIED', 'overstated receipt scope')
    need(report['probes']['meets_probe_contract'] is True and
         report['cold']['actions'] == 1086 and report['cold']['action_sha256'] == ACTIONS,
         'missing native tool or cold compile evidence')
    need(type(cold_stacks) is bool and cold_stacks == ('cold_stacks' in report), 'wrong cold entry profile')
    source = native.AFTER
    if cold_stacks:
        from build_replay.enforced import stacks
        need(report['cold_stacks'] == stacks.PROFILE, 'cold source receipt mismatch')
        source = stacks.TREE
    need(type(platform_inputs) is bool and platform_inputs == ('platform_inputs' in report),
         'wrong platform profile')
    if platform_inputs:
        from build_replay.enforced import platform_inputs as board
        need(cold_stacks and report['platform_inputs'] == board.PROFILE, 'platform source receipt mismatch')
        source = board.TREE
    record = report['policy_restore']
    need(record['stage'] == 'OBJECTS_VERIFIED' and record['status'] == 'HOLD' and
         record['source_sha256'] == source and record['base_sha256'] == native.BEFORE and
         record['headers_sha256'] == native.HEADERS and record['apple'] == native.d.APPLE and
         record['objects'] == record['invalidated'] == 1086 and record['groups'] == 8 and
         record['user_space_authorized'] is False and record['physical_handoff'] == 'HOLD' and
         json.dumps(record['initial_values']) == '[1, 1, 1]', 'unverified policy derivation')
    objects = record['policy_objects']
    need(len(objects) == len(native.DISPATCH) and {Path(x).name for x in objects} == native.DISPATCH.keys()
         and all(re.fullmatch('[a-f0-9]{64}', value) for value in
                 [record['object_manifest_sha256'], *objects.values()]), 'policy object record')
    for mode in ROLES:
        row, product = _product(report, mode)
        if cold_stacks:
            cold = _cold_record(row, mode)
            need(set(cold) == {'bytes', 'relocations', 'text_sha256', 'linked_sha256', 'runtime_checked'}
                 and type(cold['bytes']) is int and cold['bytes'] == 1052 and type(cold['relocations']) is int
                 and cold['relocations'] == 20 and cold['text_sha256'] == stacks.cold.STAGED_SHA
                 and cold['runtime_checked'] is False and re.fullmatch('[a-f0-9]{64}', cold['linked_sha256']),
                 'unverified cold range ' + mode)
        else:
            need('cold_start' not in row and 'prelink_cold_start' not in row, 'unexpected cold range')
        evidence = row['prelink_static' if mode == 'noctf' else 'static']
        need(row['objects_sha256'] == record['object_manifest_sha256'] and
             row['status'] == 'PASS' and row['build_rc'] == 0 and row['policy']['runtime_checked'] is False and
             json.dumps(row['policy']['initial_values']) == '[1, 1, 1]' and
             row['nm_undefined'] == row['ld_missing'] == row['required_missing'] == [] and
             evidence['status'] == 'STATIC_LINK_AUDIT_PASS' and evidence['undefined'] == 0 and
             product == {key: evidence[key] for key in ('bytes', 'sha256')} and
             re.fullmatch('[a-f0-9]{64}', product['sha256']), 'product receipt mismatch ' + mode)


def bundle(paths, report_path, revision, *, report_sha256=None, cold_stacks=False, platform_inputs=False):
    """Require all three plaintext products, the native build JSON and an independent revision."""
    need(set(paths) == set(ROLES), 'expected collection, standalone and pre-CTF paths')
    if report_sha256 is not None:
        need(re.fullmatch('[a-f0-9]{64}', report_sha256), 'invalid pinned receipt digest')
    raw = checked(Path(report_path), report_sha256)
    report = json.loads(raw)
    _receipt(report, revision, cold_stacks=cold_stacks, platform_inputs=platform_inputs)
    images = {}
    for mode in ROLES:
        row, product = _product(report, mode)
        item = audit(paths[mode], expected_sha256=product['sha256'], mode=mode)
        need(item['bytes'] == product['bytes'] and item['initial_values'] == row['policy']['initial_values'],
             'image/receipt mismatch ' + mode)
        if cold_stacks:
            from bootstrap_trace.linked_stacks import audit as cold_audit
            data = _read(Path(paths[mode]))
            need(digest(data) == product['sha256'], 'cold image drift')
            item['cold_start'] = cold_audit(data)
            if platform_inputs:
                from build_replay.enforced import platform_inputs as board
                item['platform_inputs'] = board.linked(data)
            need(item['cold_start'] == _cold_record(row, mode), 'cold image/receipt mismatch ' + mode)
        images[mode] = item
    relationships = compare(images)
    static_match = all(relationships.values()) and all(image['static_match'] for image in images.values())
    return dict(status='STATIC_EVIDENCE_MATCH' if static_match else 'HOLD', revision=revision,
                scope='three unstripped native inputs only', receipt_sha256=digest(raw),
                products=images, relationships=relationships, code_signature_qualified=False,
                runtime_checked=False, user_space_authorized=False, physical_handoff='HOLD')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--platform-inputs', action='store_true', help='require board clocks and DRAM profile')
    cli.add_argument('--cold-stacks', action='store_true', help='require the delayed cold entry on all products')
    cli.add_argument('--historical', action='store_true', help='recheck frozen rejection controls')
    cli.add_argument('--lab', type=Path, default=LAB)
    cli.add_argument('--archive', type=Path, default=ARCHIVE)
    for key in (*ROLES, 'report'):
        cli.add_argument('--' + key, type=Path)
    cli.add_argument('--revision', help='independently selected build commit')
    cli.add_argument('--report-sha256', help='optional independently archived result.json digest')
    args = cli.parse_args()
    paths = {key: getattr(args, key) for key in ROLES}
    native_args = [*paths.values(), args.report, args.revision]
    if args.historical:
        if any(native_args) or args.report_sha256 is not None or args.cold_stacks or args.platform_inputs:
            cli.error('choose either frozen controls or native inputs')
    elif not all(native_args):
        cli.error('provide --collection --standalone --noctf --report --revision')
    try:
        if args.historical:
            result = historical(args.lab, args.archive)
        else:
            result = bundle(paths, args.report, args.revision, report_sha256=args.report_sha256,
                            cold_stacks=args.cold_stacks, platform_inputs=args.platform_inputs)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, IndexError, struct.error, BadZipFile) as error:
        print(json.dumps(dict(status='HOLD', error=str(error), user_space_authorized=False,
                              physical_handoff='HOLD'), sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result['status'] == 'STATIC_EVIDENCE_MATCH' else 2


if __name__ == '__main__':
    raise SystemExit(main())
