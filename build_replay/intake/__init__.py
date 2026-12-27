"""Pair public Actions metadata with status, link and prelink ZIPs before local import."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from build_replay import pac
from build_replay.catalog import MACH, PATCHED, REPORT, ROOT, require
from build_replay.enforced import CONFIG, DERIVED, HOOKS, PATCHES, PINS, providers, receipt
from build_replay.recheck import PRE_FILE
from build_replay.source_inputs import HEADERS
from . import cms, files

ROLES = ('collection', 'standalone', 'noctf')


def strict_equal(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def paired(summary, report, revision):
    require(report['revision'] == revision and report['status'] == 'PASS' and report['phase'] == 'archive',
            'UNSUCCESSFUL_OR_FOREIGN_BUILD')
    fields = ('revision', 'status', 'phase', 'physical_handoff', 'boot_demonstrated', 'pid1',
              'object_cache_used', 'runtime_trust', 'code_signature_qualified')
    expected = {k: report[k] for k in fields}
    expected['linked_sha256'] = {m: report['links'][m]['static']['sha256'] for m in receipt.MODES}
    require(strict_equal(summary, expected), 'STATUS_REPORT_MISMATCH')


def checks(report, revision, *, cold_stacks=False, platform_inputs=False):
    # Reuse the post-import checker's necessary receipt conditions. No
    # plaintext is present here. Only final_image.bundle can check images.
    from policy_restore import final_image, native
    final_image._receipt(report, revision, cold_stacks=cold_stacks, platform_inputs=platform_inputs)
    require(report['classic_available'] is True and report['desktop'] == 'HOLD' and
            report['derived'] == DERIVED and report['patched_sha256'] == PATCHED and
            report['patch_list_sha256'] == PATCHES and report['config_sha256'] == CONFIG and
            report['headers'] == {path: count for _, path, count, _ in HEADERS.values()},
            'SOURCE_OR_CONFIGURATION_DRIFT')
    require(report['compiler_sha256'] == report['probes']['compiler_sha256'] and
            report['compiler'] == report['probes']['version'] and pac.compare_compatibility(report['probes']),
            'APPLE_COMPILER_PROBES')
    base = report['bootstrap']
    require(base['status'] == 'B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD' and
            base['link_missing'] == 0 and base['link_objects'] == 1086 and base['returncode'] > 0 and
            base['firehose']['archs'] == 'arm64e' and report['cold']['unresolved'] == sorted(HOOKS),
            'BOOTSTRAP_RECORD')
    pins = json.loads((ROOT/'b36/providers.json').read_bytes())
    require(report['pins'] == {key: pins[key]['commit'] for key in PINS} and
            set(report['providers']) == set(providers.ARCHIVES) | {'pre-wfi'}, 'PROVIDER_SET')
    for row in report['providers'].values():
        require(row['arch'] == 'arm64e' and
                all(re.fullmatch('[a-f0-9]{64}', row[k]) for k in ('sha256', 'log_sha256')), 'PROVIDER_RECEIPT')
    require(report['recheck'] == dict(status='ALL_REQUESTED_ROWS_RECORDED', physical_handoff='HOLD',
                                      request_entrylog=False, revision=revision,
                                      modes=dict.fromkeys(receipt.MODES, 'RECORDED'), errors=[]),
            'LINK_RECHECK_MISSING')
    required = sorted(set.union(*providers.PROVIDES.values(), *native.DISPATCH.values()))
    for mode in receipt.MODES:
        row = report['links'][mode]
        receipt.verify_mode(mode, row)
        require(row['policy']['mandatory_symbols'] == required, 'MISSING_REQUIRED_SYMBOLS')
    require(report['links']['collection']['devices'] == report['links']['standalone']['devices'],
            'DEVICE_TABLE_MISMATCH')
    for mode in ROLES:
        row, plain = final_image._product(report, mode)
        audit = row['prelink_static' if mode == 'noctf' else 'static']
        require(type(plain['bytes']) is int and 0 < plain['bytes'] <= files.DER_LIMIT and
                audit['tg0_bytes'] == audit['tg1_bytes'] == 4096 and audit['deployment'] == 'iOS 27.0' and
                bool(audit['threaded_starts']) == (mode == 'standalone') and
                bool(audit['lc_dyld_chained_fixups_bytes']) == (mode != 'standalone') and
                audit['boot_demonstrated'] is False and audit['physical_handoff'] == 'HOLD',
                'INCONSISTENT_NATIVE_FORMAT')


def products(link, prelink, report):
    cert = cms.certificate()
    verified = {}
    for mode in ROLES:
        if mode == 'noctf':
            z, member, suffix = prelink, PRE_FILE, '.noctf'
            row = report['links']['collection']
            expected = row['prelink_encrypted_sha256']
        else:
            z, member, suffix = link, mode+'.der', ''
            row = report['links'][mode]
            expected = row['encrypted_sha256']
        verified[mode] = cms.envelope(z.read(member), expected, row[MACH+suffix], cert)
    require(verified['collection']['sha256'] != verified['standalone']['sha256'] and
            len({x['encrypted_sha256'] for x in verified.values()}) == 3, 'REUSED_PRODUCT')
    return verified


def publish(path, data):
    """Commit only the exact receipt, never replacing an existing destination."""
    with NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.link(tmp, path)
        finally:
            tmp.unlink()


def verify(paths, artifacts, run_id, attempt, revision, *, report_out=None, metadata_sha256=None,
           cold_stacks=False, platform_inputs=False):
    require(set(paths) == set(files.KINDS), 'NEED_ALL_THREE_PACKAGES')
    with files.ordinary(artifacts, 4 << 20) as source:
        raw = source.read()
    manifest_hash = sha256(raw).hexdigest()
    require(metadata_sha256 is None or metadata_sha256 == manifest_hash, 'ARTIFACT_METADATA_CHANGED')
    selected = files.select(files.document(raw), run_id, attempt, revision)
    with ExitStack() as stack:
        z = {k: stack.enter_context(files.package(paths[k], k, selected[k])) for k in files.KINDS}
        summary = files.document(z['status'].read('summary.json'))
        raw = z['link'].read('result.json')
        require(raw == z['prelink'].read(REPORT), 'CROSS_PACKAGE_RECEIPT_BYTES')
        report = files.document(raw)
        paired(summary, report, revision)
        checks(report, revision, cold_stacks=cold_stacks, platform_inputs=platform_inputs)
        verified = products(z['link'], z['prelink'], report)
    if report_out is not None:
        publish(report_out, raw)
    return dict(status='ENCRYPTED_PACKAGES_MATCH', run_id=run_id, attempt=attempt, revision=revision,
                artifacts=selected, metadata_sha256=manifest_hash, report_sha256=sha256(raw).hexdigest(),
                report_written=report_out is not None, products=verified, decrypted=False,
                plaintext_verified=False, user_space_authorized=False, runtime_trust='UNVERIFIED',
                code_signature_qualified=False, physical_handoff='HOLD')
