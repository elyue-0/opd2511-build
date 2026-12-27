"""Read-only replay of the first complete enforced triplet. Emit only preservation metadata."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re

from build_replay.catalog import require
from . import files, strict_equal, verify

RUN = 52137415235
ATTEMPT = 1
REVISION = 'b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7'
EVIDENCE = Path('/mnt/e/OPD2511/evidence')/f'enforced-{RUN}'
METADATA = 'a434a3184a6ab973b72e3e89934ab2ebf6feb493aa38024869d3c499dd7f424f'
SUMMARY = '5417cffcdf4aaeb6306a3e405a887f45d99e50632a2e5e455fbd62861c9b8d60'
REPORT = '604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5'
INTAKE = '30ea13daa3e02098f04ebf13db0ae87aa35708690bbc5d2eb57cdedc0b031afb'


def pinned(path, digest):
    with files.ordinary(path, files.JSON_LIMIT) as source:
        data = source.read(files.JSON_LIMIT+1)
    require(sha256(data).hexdigest() == digest, 'FROZEN_DOCUMENT_CHANGED')
    return files.document(data)


def paths(folder):
    return {k: folder/f'opd2511-enforced-{k}-{RUN}-{ATTEMPT}.zip' for k in files.KINDS}


def snapshot(metadata, selected):
    # Inventory fields in these exact archived bytes. This is not an assertion
    # about the shape or completeness of a later Actions API response.
    rows = metadata['artifacts']
    require(set(metadata) == {'artifacts'} and len(rows) == len(selected) == 3, 'FROZEN_ROW_SET')
    records = {row['name']: row for row in rows}
    summary = {}
    for kind, item in selected.items():
        row = records[item['name']]
        base = 'https://api.github.com/repos/elyue-0/opd2511-build/actions/artifacts/'+str(row['id'])
        require(row['url'] == base and row['archive_download_url'] == base+'/zip', 'FROZEN_API_LOCATION')
        recorded = [row[k] for k in ('created_at', 'updated_at', 'expires_at')]
        start, update, expiry = map(datetime.fromisoformat, recorded)
        require(all(v.endswith('Z') for v in recorded) and start <= update < expiry and row['expired'] is False,
                'FROZEN_CAPTURE_DATES')
        require(set(row['workflow_run']) == {'id', 'repository_id', 'head_repository_id', 'head_branch', 'head_sha'},
                'FROZEN_RUN_FIELDS')
        summary[kind] = dict(id=item['id'], bytes=item['size_in_bytes'], sha256=item['digest'][7:],
                             created_at=row['created_at'], expires_at=row['expires_at'])
    return summary


def locations(document):
    """Inspect only the pinned receipt. Never include a path or arbitrary text in the output."""
    counts = Counter()

    def visit(value, field):
        if isinstance(value, dict):
            for key, child in value.items():
                visit(key, '')
                visit(child, field+'.'+key)
        elif isinstance(value, list):
            for child in value:
                visit(child, field+'[]')
        elif isinstance(value, str):
            require(not re.search(r'(?i)://|[a-z]:\\|[/\\](?:Users|home|private|tmp)[/\\]|'
                                  r'private key|bearer |password|cookie|token|access_key|client_secret|@', value),
                    'REVIEW_TEXT_LOCALLY')
            if value.startswith('/'):
                parts = PurePosixPath(value).parts
                require(parts[1:5] == ('Applications', 'Xcode_26.6.app', 'Contents', 'Developer') and
                        '..' not in parts, 'REVIEW_PATH_LOCALLY')
                counts['tools' if field.startswith('.tools.') else field] += 1
            else:
                require(not re.search(r'[\s=](?:-I)?/|^-I/|^~/', value), 'REVIEW_EMBEDDED_PATH_LOCALLY')

    visit(document, '')
    require(counts == {'tools': 8, '.probes.path': 1, '.driver_recipe.absent_sdk_includes[]': 2},
            'FROZEN_PATH_INVENTORY')
    return dict(xcode_tools=counts['tools'], compiler_probe=counts['.probes.path'],
                sdk_includes=counts['.driver_recipe.absent_sdk_includes[]'])


def replay(folder, receipts=None):
    archives = paths(folder)
    manifest = folder/'artifacts.json'
    # First use the production entry point without publishing any new file.
    result = verify(archives, manifest, RUN, ATTEMPT, REVISION, metadata_sha256=METADATA)
    require(result['status'] == 'ENCRYPTED_PACKAGES_MATCH' and result['report_sha256'] == REPORT
            and result['report_written'] is False, 'FROZEN_ADMISSION_DRIFT')
    metadata = pinned(manifest, METADATA)
    selected = result['artifacts']
    with files.package(archives['status'], 'status', selected['status']) as z:
        require(sha256(z.read('summary.json')).hexdigest() == SUMMARY, 'FROZEN_SUMMARY_DRIFT')
    with files.package(archives['link'], 'link', selected['link']) as z:
        data = z.read('result.json')
        require(sha256(data).hexdigest() == REPORT, 'FROZEN_RECEIPT_DRIFT')
        report = files.document(data)
        counts = locations(report)
    if receipts is not None:
        pinned(receipts/'result.json', REPORT)
        saved = pinned(receipts/'intake.json', INTAKE)
        # The original run published result.json once. This replay does not.
        require(strict_equal(saved, dict(result, report_written=True)), 'SAVED_ADMISSION_DRIFT')
    return dict(scope='FROZEN_ENCRYPTED_REPLAY_ONLY', status=result['status'], revision=REVISION,
                run_id=RUN, attempt=ATTEMPT, artifacts=snapshot(metadata, selected), metadata_sha256=METADATA,
                summary_sha256=SUMMARY, report_sha256=REPORT, saved_intake_sha256=INTAKE if receipts else None,
                xcode_path_counts=counts, absent_metadata=['total_count', 'workflow_run.run_attempt',
                                                           'workflow_run.conclusion'],
                decrypted=result['decrypted'], plaintext_verified=result['plaintext_verified'],
                runtime_trust=result['runtime_trust'], code_signature_qualified=result['code_signature_qualified'],
                physical_handoff=result['physical_handoff'], pid1=report['pid1'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--evidence', type=Path, default=EVIDENCE)
    cli.add_argument('--receipts', type=Path, help='also require the saved intake.json and result.json')
    args = cli.parse_args()
    try:
        result = replay(args.evidence, args.receipts)
    except Exception as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch('[A-Z0-9_]{1,80}', str(exc)) else type(exc).__name__
        print(json.dumps(dict(status='HOLD', reason=reason, decrypted=False)))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
