"""Use real archived M1 CMS and ZIP inputs as compatibility and rejection controls."""
import argparse
import json
from pathlib import Path

from pyasn1.codec.der import decoder
from pyasn1_modules import rfc5652

from build_replay.catalog import JOBS, MACH, ORDINARY, PRELINK, REPORT, archive, require
from build_replay.receipts import MANIFEST
from build_replay.recheck import PRE_FILE
from . import cms, files


def refuse(reason, operation, *args):
    try:
        operation(*args)
    except ValueError as exc:
        require(str(exc) == reason, 'WRONG_HISTORICAL_REJECTION')
        return reason
    raise ValueError('HISTORICAL_CONTROL_ACCEPTED')


def run(folder):
    from policy_restore import final_image
    revision, link_sha = JOBS[ORDINARY]
    cert = cms.certificate()
    rows = [r for r in files.document(MANIFEST.read_bytes()) if str(r['workflow_run']['id']) == ORDINARY]
    refusals = [refuse('ARTIFACT_NAME_MISMATCH', files.select, rows, int(ORDINARY), 1, revision)]
    products = {}
    with archive(folder/f'link-{ORDINARY}.zip', link_sha) as link, \
            archive(folder/f'prelink-{ORDINARY}.zip', PRELINK) as pre:
        files.layout(pre, files.LAYOUT['prelink'], files.directory(pre.fp, 2))
        refusals.append(refuse('ZIP_MEMBER_SET', files.layout, link, files.LAYOUT['link'], link.start_dir))
        raw = pre.read(REPORT)
        require(raw == link.read(REPORT), 'HISTORICAL_REPORT_DRIFT')
        report = files.document(raw)
        refusals.append(refuse('new cold native build required', final_image._receipt, report, revision))
        for mode in ('standalone', 'collection', 'noctf'):
            row, product = final_image._product(report, mode)
            if mode == 'noctf':
                data, expected = pre.read(PRE_FILE), row['prelink_encrypted_sha256']
            else:
                data, expected = link.read('m1-evidence/'+mode+'.der'), row['encrypted_sha256']
            products[mode] = cms.envelope(data, expected, product, cert)
        refusals.append(refuse('CIPHERTEXT_DIGEST', cms.envelope, data, '0'*64, product, cert))
        refusals.append(refuse('CIPHERTEXT_EXTENT', cms.envelope, data, expected,
                               dict(product, bytes=product['bytes']+16), cert))
        # Inspect and vary decoded identifiers in memory only. Never encode or save a changed envelope.
        info, _ = decoder.decode(data, asn1Spec=rfc5652.ContentInfo())
        ed, _ = decoder.decode(bytes(info['content']), asn1Spec=rfc5652.EnvelopedData())
        cms.recipient(ed, cert)
        transport = ed['recipientInfos'][0]
        transport['ktri']['rid']['issuerAndSerialNumber']['serialNumber'] = 0
        refusals.append(refuse('WRONG_RECIPIENT', cms.recipient, ed, cert))
        ed['recipientInfos'][1] = transport
        refusals.append(refuse('EXPECTED_ONE_KEY_TRANSPORT_RECIPIENT', cms.recipient, ed, cert))
    return dict(status='HISTORICAL_CONTROLS_ONLY', source_run=ORDINARY, accepted_for_import=False,
                rejections=refusals, envelopes=products, decrypted=False, physical_handoff='HOLD')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    print(json.dumps(run(cli.parse_args().evidence), indent=2, sort_keys=True))
