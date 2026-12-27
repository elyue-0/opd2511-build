"""Verify both native kernels and stage only the existing encrypted M1 package formats."""
from hashlib import sha256
import json
import shutil
import struct
import sys

from build_replay.catalog import MACH, REPORT, ROOT, checked_row, digest, regular, require
from build_replay.recheck import PRE_FILE, check
from . import providers

sys.path.insert(0, str(ROOT / 'offline'))
from stack_abi import Mach, named

# Structure shared by the frozen 52076903323 M1 packages. Includes recipient
# identifier and algorithms, excluding lengths, encrypted key, IV and payload.
CMS_HEADER = '6dbf8d30275df4a8e6e20386c13f91273a3541f4369680523c8d805c726de459'
MODES = ('collection', 'standalone')


def binary_policy(kernel, native):
    data = regular(kernel).read_bytes()
    image = Mach(data, 0, 2)
    required = set.union(*providers.PROVIDES.values(), *native.DISPATCH.values())
    symbols = named(image, required)
    base, _, offset, size = image.segments['__DATA_CONST']
    flags = [symbols[s] for s in native.FLAGS]
    require(len(set(flags)) == 3 and all(base <= a <= base+size-4 and a % 4 == 0 for a in flags),
            'policy globals outside constant data')
    initial = [struct.unpack_from('<I', data, offset+a-base)[0] for a in flags]
    require(initial == [1, 1, 1], 'linked policy initializers')
    require(not any(needle in data for needle in native.d.RETIRED), 'retired policy reference')
    return dict(initial_values=initial, mandatory_symbols=sorted(required), runtime_checked=False)


def check_envelope(path, expected, plain):
    # Reject a renamed Mach-O or a different CMS profile. This is a format
    # and receipt check. It neither decrypts nor authenticates the payload.
    require(digest(path) == expected and expected != plain['sha256'], 'wrong encrypted package')
    with path.open('rb') as f:
        raw = f.read(566)
    total = path.stat().st_size
    require(len(raw) == 566 and total == 566 + (plain['bytes'] // 16 + 1) * 16 and
            sha256(raw[6:17] + raw[29:128] + raw[518:544]).hexdigest() == CMS_HEADER, 'CMS profile drift')
    for start, tag in ((0, 0x30), (17, 0xa0), (23, 0x30), (512, 0x30), (560, 0x80)):
        require(raw[start:start+2] == bytes([tag, 0x84]) and
                int.from_bytes(raw[start+2:start+6], 'big') == total-start-6, 'CMS extent')


def verify_mode(mode, row):
    checked_row(row)
    require(row['static']['status'] == 'STATIC_LINK_AUDIT_PASS' and
            bool(row['static']['lc_dyld_chained_fixups_bytes']) == (mode == 'collection') and
            bool(row['static']['threaded_starts']) == (mode == 'standalone') and
            row['policy']['initial_values'] == [1, 1, 1], 'kernel format or policy mismatch')


def verify_both(report, revision, work):
    require(report['policy_restore']['stage'] == 'OBJECTS_VERIFIED', 'incomplete policy audit')
    for mode in MODES:
        verify_mode(mode, report['links'][mode])
    receipt = dict(report, status='PASS')
    result = check(receipt, revision, False, lambda path: digest(work/path))
    require(result['status'] == 'ALL_REQUESTED_ROWS_RECORDED', 'aggregate link audit failed')
    require(receipt['links']['collection']['static']['sha256'] != receipt['links']['standalone']['static']['sha256'],
            'identical link outputs')
    return result


def stage(work, out, report, revision):
    """Move three verified envelopes to the success-only upload allowlist."""
    report['recheck'] = verify_both(report, revision, work)
    files = {}
    for mode in MODES:
        row = report['links'][mode]
        files['m1-evidence/' + mode + '.der'] = (row['encrypted_sha256'], row[MACH])
    collection = report['links']['collection']
    files[PRE_FILE] = (collection['prelink_encrypted_sha256'], collection[MACH + '.noctf'])
    for rel, (expected, raw) in files.items():
        source = work/rel
        require(source.resolve(strict=True) == source, 'redirected envelope')
        check_envelope(source, expected, raw)
    out.mkdir()
    for rel, (expected, raw) in files.items():
        path = out/rel
        path.parent.mkdir(exist_ok=True)
        shutil.copyfile(work/rel, path)
        check_envelope(path, expected, raw)
    result = dict(report, status='PASS', scope='ENFORCED_NATIVE_LINKS_ONLY')
    (out/REPORT).write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    return result
