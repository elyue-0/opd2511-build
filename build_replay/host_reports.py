"""Audit the nine frozen host reports using only Python's standard library. No binary is opened."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat

RUN = 52137415235
BUILD = 'b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7'
SNAPSHOT = '3f5275810be8ab9b956a4d0ca93432f73b52cbb8'
METADATA = 'a434a3184a6ab973b72e3e89934ab2ebf6feb493aa38024869d3c499dd7f424f'
JOB = 'a50f4695d32b5ef31cc4c45e9393a08a87697e10ac05fb545841756f230625ef'
WORKFLOW = '04c14b46865ce3dc72a008d25c773147eca0d3cc7859e82d75b59a622ed8f042'
MACH = 'mach.development.bcm2837.unstripped'
PINS = {
    'final_image': '523109e4d3c84f4292ad9735dc4840976c7ca793cab98f72f6c3e20154f0a3e1',
    'input': '690c15a7dd330bf23206231f1c11ae89ae4e714d2b5acf9704f83af5d9e7663c',
    'intake': '30ea13daa3e02098f04ebf13db0ae87aa35708690bbc5d2eb57cdedc0b031afb',
    'kpi-real': 'ebb4ff54d013d6dc20dd4c0c1af61b77c3051ccc9b9421c692b696bdbad519de',
    'measurements': '64ed6f9aed8705f4b5988a11570ae9e26520eb83e8a1a9c6073d96ee6a9dbcbf',
    'provenance': '1d704d6e76171c3083a4e98bc018b7060130873d4636deb4dae60eefc8d90028',
    'replay': '9cd64677e4cae181846126537667a2095c46330603e6a4c6f529f0e202901ca5',
    'result': '604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5',
    'review': 'd25e8c1f1a416e474d318802f39f5c1a5191a78b19421e47a0682461638f96a5',
}
HOLDS = ['declared_kpi_incomplete', 'omitted_personalities', 'stack_import_difference',
         'unowned_stock_executable_bytes']
FALSE = set('boot_demonstrated user_space_authorized code_signature_qualified decrypted plaintext_verified '
            'runtime_checked signature_validated fileset_created legacy_chain_admitted new_kpi_authorization '
            'prelink_admission_changed remote_attestation object_cache_used entrylog_requested '
            'full_job_times_recorded independent_run_attempt_recorded independent_workflow_path_recorded'.split())
BOUNDS = dict.fromkeys(FALSE, False) | dict(physical_handoff='HOLD', pid1='HOLD', desktop='HOLD',
    runtime_trust='UNVERIFIED', runtime_abi='NOT_TESTED', signature_validation='NOT_PERFORMED',
    private_semantics='UNVERIFIED', revision=BUILD, run_id=RUN, attempt=1, artifact_attempt=1)


def need(valid, reason):
    if not valid:
        raise ValueError(reason)


def load(root):
    # The fixed filenames are the only inputs. Paths inside a receipt are never followed.
    need(root.resolve(strict=True) == Path(os.path.abspath(root)), 'REDIRECTED_DIRECTORY')
    names = {f.name for f in root.iterdir() if f.suffix.lower() == '.json'}
    need(names == {name+'.json' for name in PINS}, 'REPORT_SET')
    docs = {}
    for name, expected in PINS.items():
        path = root/(name+'.json')
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
            need(stat.S_ISREG(os.fstat(src.fileno()).st_mode), 'NOT_REGULAR')
            raw = src.read(65537)
        need(len(raw) <= 65536 and sha256(raw).hexdigest() == expected, 'REPORT_DIGEST')
        docs[name] = json.loads(raw)
    return docs


def bounds(node):
    if isinstance(node, dict):
        for k, value in node.items():
            if k in BOUNDS:
                want = BOUNDS[k]
                need(type(value) is type(want) and value == want, 'CLAIM_OR_REVISION_DRIFT')
            bounds(value)
    elif isinstance(node, list):
        for value in node:
            bounds(value)


def origin(docs):
    result, intake, replay, proof = (docs[k] for k in ('result', 'intake', 'replay', 'provenance'))
    h = proof['hashes']
    need(result['status'] == 'PASS' and result['scope'] == 'ENFORCED_NATIVE_LINKS_ONLY' and
         result['phase'] == 'archive' and result['recheck']['revision'] == BUILD and
         intake['status'] == replay['status'] == 'ENCRYPTED_PACKAGES_MATCH' and
         proof['status'] == 'SAVED_OBSERVATIONS_MATCH' and proof['scope'] == 'OFFLINE_ENFORCED_PROVENANCE' and
         h['job'] == JOB and h['workflow'] == WORKFLOW and
         h['artifacts'] == intake['metadata_sha256'] == replay['metadata_sha256'] == METADATA and
         h['report'] == intake['report_sha256'] == replay['report_sha256'] == PINS['result'] and
         h['saved_intake'] == replay['saved_intake_sha256'] == PINS['intake'], 'ORIGIN_CHAIN')
    # Reproduce the status member serialization, including its final newline.
    keys = ('revision', 'status', 'phase', 'physical_handoff', 'boot_demonstrated', 'pid1',
            'object_cache_used', 'runtime_trust', 'code_signature_qualified')
    summary = {k: result[k] for k in keys}
    summary['linked_sha256'] = {k: v['static']['sha256'] for k, v in result['links'].items()}
    digest = sha256((json.dumps(summary, indent=2, sort_keys=True)+'\n').encode()).hexdigest()
    need(digest == h['summary'] == replay['summary_sha256'], 'STATUS_DIGEST')
    uploads = proof['timeline']['uploads']
    need(set(uploads) == set(replay['artifacts']) == set(intake['artifacts']) == {'status', 'link', 'prelink'},
         'ARTIFACT_SET')
    for role, row in intake['artifacts'].items():
        need(row['name'] == f'opd2511-enforced-{role}-{RUN}-1' and
             all((saved['id'], saved['bytes'], 'sha256:'+saved['sha256']) ==
                 (row['id'], row['size_in_bytes'], row['digest']) for saved in
                 (replay['artifacts'][role], uploads[role])), 'ARTIFACT_CHAIN')
    return digest


def products(docs):
    native, intake, image = (docs[k] for k in ('result', 'intake', 'final_image'))
    policy = native['policy_restore']
    need(policy['stage'] == 'OBJECTS_VERIFIED' and policy['status'] == 'HOLD' and
         native['cold']['actions'] == policy['objects'] == policy['invalidated'] == 1086 and
         policy['groups'] == 8 and json.dumps(policy['initial_values']) == '[1, 1, 1]', 'COLD_OBJECTS')
    decoded = image['products']
    need(set(decoded) == set(intake['products']) == {'collection', 'standalone', 'noctf'} and
         image['receipt_sha256'] == PINS['result'] and image['status'] == 'STATIC_EVIDENCE_MATCH' and
         image['scope'] == 'three unstripped native inputs only', 'IMAGE_RECEIPT')
    hashes = {}
    for role, row in decoded.items():
        pre = role == 'noctf'
        link = native['links']['collection' if pre else role]
        static = link['prelink_static' if pre else 'static']
        raw = link[MACH+('.noctf' if pre else '')]
        envelope = intake['products'][role]
        need(link['objects_sha256'] == policy['object_manifest_sha256'] and link['status'] == 'PASS' and
             link['build_rc'] == 0 and static['undefined'] == row['undefined'] == 0 and
             all((item['sha256'], item['bytes']) == (raw['sha256'], raw['bytes'])
                 for item in (static, envelope, row)) and row['role'] == role, 'PRODUCT_IDENTITY')
        need(link['prelink_encrypted_sha256' if pre else 'encrypted_sha256'] == envelope['encrypted_sha256']
             and envelope['recipients'] == 1 and
             envelope['encrypted_bytes'] == 566+(raw['bytes']//16+1)*16, 'ENVELOPE_RECEIPT')
        need(row['static_match'] is row['expected_digest_checked'] is True and not row['failed'] and
             row['dependencies'] == 41 and row['initial_values'] == policy['initial_values'] and
             row['encoding'] == ('__thread_starts' if role == 'standalone' else 'arm64e_kernel_7') and
             all(v is True for v in row['checks'].values()), 'STATIC_IMAGE_CLAIMS')
        hashes[role] = raw['sha256']
    need(len(set(hashes.values())) == 3 and decoded['collection']['identity'] == decoded['noctf']['identity']
         and decoded['standalone']['identity']['uuid'] != decoded['collection']['identity']['uuid']
         and all(v is True for v in image['relationships'].values()), 'IMAGE_RELATIONSHIPS')
    return hashes


def layouts(docs, hashes):
    before, after, measured = (docs[k] for k in ('input', 'review', 'measurements'))
    need(before['status'] == after['status'] == 'HOLD' and before['scope'] == 'plaintext_static_review' and
         before['report_sha256'] == PINS['result'] and before['products'] == hashes and
         before['native_sha256'] == hashes['noctf'] and before['native_failed'] == [] and
         before['intake'] == dict(run_id=RUN, attempt=1, metadata_sha256=METADATA), 'PRELINK_ORIGIN')
    need(before['filesets'] == {} and before['holds'] == ['declared_kpi_incomplete'] and
         dict(after, filesets={}, holds=before['holds']) == before, 'PRELINK_COMPARISON')
    need(set(after['filesets']) == set(after['inputs']) == set(measured['outputs']) == {'apfs', 'pair'} and
         len(set(measured['outputs'].values())) == 2, 'FILESET_PAIR')
    for role, layout in after['filesets'].items():
        inputs = after['inputs'][role]
        policy = layout['kernel_policy']
        need(layout['sha256'] == measured['outputs'][role] and layout['mapping_sha256'] == measured['map_sha256']
             and layout['bytes'] == 142573568 and layout['members'] == len(inputs['executable'])+1
             and layout['native_slots']+layout['kext_slots'] == layout['chain_slots']
             and layout['registered_closure_exact'] is True and
             policy['static_match'] is policy['startup_registered'] is True and not policy['failed'] and
             policy['dependencies'] == 41 and json.dumps(policy['initial_values']) == '[1, 1, 1]', 'FILESET_LAYOUT')
        # Preserve the observed holds in both layouts. No signature or
        # binary decision may be inferred from a missing strong import count.
        need(inputs['missing_strong'] == 0 and
             sum(inputs['undeclared_kpi_by_stock_set'].values()) == inputs['undeclared_kpi_unique'] > 0 and
             layout['omitted_personalities'] == ['com.apple.iokit.CoreAnalyticsFamily', 'com.apple.security.Image4']
             and layout['stack_import_difference'] is True and layout['ordinary_map_differences'] == 1 and
             0 < layout['residual_text']['nonzero'] <= layout['residual_text']['unowned_bytes'] and
             after['holds'] == HOLDS, 'UNSUPPORTED_HOLD_LIST')


def kpi(docs):
    # This receipt has no direct revision. It is evidence about the APFS
    # measurement only, tied by the stock, pre-CTF, APFS and Apple input IDs.
    k, review, measured = (docs[n] for n in ('kpi-real', 'review', 'measurements'))
    inputs, apfs = k['inputs'], review['inputs']['apfs']
    need('revision' not in k and k['status'] == 'HOLD' and k['observation'] == 'STATIC_CONSUMER_COMPARISON' and
         k['apple'] == docs['result']['policy_restore']['apple'] and k['stock_sha256'] == review['stock_sha256']
         and k['native_sha256'] == review['native_sha256'] and
         k['fileset_sha256'] == measured['outputs']['apfs'], 'INDIRECT_KPI_ORIGIN')
    need(inputs['versions_checked'] == apfs['version_edges'] and
         set(inputs['direct_requirements']) == set(apfs['executable']) and
         inputs['consumer_symbol_pairs'] == sum(r['kpi_unlisted'] for r in apfs['executable'].values()) and
         {name: group['unlisted'] for name, group in inputs['groups'].items()} ==
         apfs['undeclared_kpi_by_stock_set'] and
         inputs['selected_unique'] == inputs['unlisted'] == apfs['undeclared_kpi_unique'] == 176 and
         inputs['declaration_delta']['required_declarations'] == 176 and
         inputs['declaration_delta']['new_exact_declarations'] == 0 and
         k['fileset_bindings_matched'] == k['source_bindings']['selected_sites'] == 5169, 'KPI_SCOPE')


def check(docs):
    need(set(docs) == set(PINS), 'REPORT_SET')
    bounds(docs)
    for name, row in docs.items():
        need(row['physical_handoff'] == 'HOLD' and (name == 'kpi-real' or row['revision'] == BUILD),
             'REPORT_SCOPE')
    summary = origin(docs)
    hashes = products(docs)
    layouts(docs, hashes)
    kpi(docs)
    # Every frozen report was emitted with exactly this canonical layout.
    # Also bind fields outside the semantic checks and prohibit added claims.
    for name, report in docs.items():
        canonical = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
        need(sha256(canonical).hexdigest() == PINS[name], 'UNREVIEWED_REPORT_FIELDS')
    return dict(scope='FROZEN_PUBLIC_JSON_ONLY', status='STATIC_REPORTS_CONSISTENT', snapshot=SNAPSHOT,
                build_revision=BUILD, run_id=RUN, artifact_attempt=1, direct_revision_reports=8,
                indirect_revision_reports=['kpi-real.json'], status_member_sha256=summary,
                report_hashes={k+'.json': v for k, v in PINS.items()}, holds=docs['review']['holds'],
                undeclared_kpi={k: v['undeclared_kpi_unique'] for k, v in docs['review']['inputs'].items()},
                encrypted_packages_reverified=False, plaintext_reverified=False, runtime_checked=False,
                code_signature_qualified=False, signature_validation='NOT_PERFORMED', runtime_trust='UNVERIFIED',
                boot_demonstrated=False, pid1='HOLD', user_space_authorized=False, physical_handoff='HOLD')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--receipts', type=Path,
                      default=Path(__file__).resolve().parent.parent/'policy_restore/receipts'/str(RUN))
    args = cli.parse_args()
    try:
        result = check(load(args.receipts))
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        code = str(exc) if type(exc) is ValueError else type(exc).__name__
        print(json.dumps(dict(status='HOLD', reason=code, scope='FROZEN_PUBLIC_JSON_ONLY')))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
