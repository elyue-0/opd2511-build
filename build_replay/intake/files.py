"""Only the three precise GitHub artifact names, ZIP layouts and immutable REST digest pairs."""
from contextlib import contextmanager
from hashlib import file_digest
import json
import os
import re
import stat
import struct
from zipfile import ZipFile, ZIP_DEFLATED, ZIP_STORED

from build_replay.catalog import REPORT, require
from build_replay.receipts import REPO_ID
from build_replay.recheck import PRE_FILE

KINDS = ('status', 'link', 'prelink')
JSON_LIMIT = 1 << 20
DER_LIMIT = 256 << 20
LAYOUT = {
    'status': {'summary.json': JSON_LIMIT},
    'link': {'result.json': JSON_LIMIT, 'collection.der': DER_LIMIT, 'standalone.der': DER_LIMIT},
    'prelink': {REPORT: JSON_LIMIT, PRE_FILE: DER_LIMIT},
}


def pairs(items):
    result = dict(items)
    require(len(items) == len(result), 'DUPLICATE_JSON_FIELD')
    return result


def bad_number(_):
    raise ValueError('NONFINITE_JSON_NUMBER')


def document(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=bad_number)


@contextmanager
def ordinary(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, 'UNBOUNDED_OR_NONREGULAR_INPUT')
        yield f
        current = path.lstat()
        require(os.path.samestat(st, current) and st.st_size == current.st_size and
                st.st_mtime_ns == current.st_mtime_ns and st.st_ctime_ns == current.st_ctime_ns,
                'INPUT_CHANGED_DURING_VERIFICATION')


def positive(n):
    return type(n) is int and 0 < n < 2**63


def select(metadata, run_id, attempt, revision):
    require(positive(run_id) and positive(attempt) and re.fullmatch('[a-f0-9]{40}', revision),
            'INVALID_RUN_IDENTITY')
    rows = metadata['artifacts'] if isinstance(metadata, dict) else metadata
    require(isinstance(rows, list) and rows, 'MISSING_ARTIFACT_ROWS')
    found, ids, names = {}, set(), set()
    for row in rows:
        run = row['workflow_run']
        require(type(run['id']) is int and run['id'] == run_id and run['head_sha'] == revision and
                run['repository_id'] == run['head_repository_id'] == REPO_ID and
                run['head_branch'] == 'codex/opd2511-m1', 'ARTIFACT_RUN_MISMATCH')
        match = re.fullmatch(r'opd2511-enforced-(status|link|prelink)-([1-9][0-9]*)-([1-9][0-9]*)', row['name'])
        require(match and int(match[2]) == run_id and int(match[3]) <= attempt, 'ARTIFACT_NAME_MISMATCH')
        require(positive(row['id']) and row['id'] not in ids and row['name'] not in names,
                'DUPLICATE_ARTIFACT_ID_OR_NAME')
        names.add(row['name'])
        ids.add(row['id'])
        if int(match[3]) < attempt:
            continue  # A REST listing can also contain earlier attempts of this exact run.
        require(positive(row['size_in_bytes']) and re.fullmatch('sha256:[a-f0-9]{64}', row['digest']),
                'ARTIFACT_LENGTH_OR_DIGEST_MISSING')
        found[match[1]] = {key: row[key] for key in ('name', 'id', 'size_in_bytes', 'digest')}
    require(set(found) == set(KINDS) and len({v['digest'] for v in found.values()}) == 3,
            'INCOMPLETE_OR_REUSED_ATTEMPT')
    return found


def directory(f, count):
    """Bound the central directory before zipfile interprets any members."""
    size = f.seek(0, 2)
    require(size >= 22, 'SHORT_ZIP')
    f.seek(-22, 2)
    magic, disk, start, here, total, length, offset, comment = struct.unpack('<4s4H2IH', f.read(22))
    require(magic == b'PK\x05\x06' and not disk and not start and not comment and
            here == total == count and 0 < length <= 8192 and offset+length+22 == size,
            'UNEXPECTED_ZIP_DIRECTORY')
    return offset


def layout(z, expected, start):
    """Reject duplicate, hidden, redirected and unreferenced local ZIP records."""
    entries = sorted(z.infolist(), key=lambda info: info.header_offset)
    require(z.start_dir == start and not z.comment and sorted(z.namelist()) == sorted(expected),
            'ZIP_MEMBER_SET')
    offset = 0
    for entry in entries:
        name = entry.filename
        require(entry.orig_filename == name and not entry.is_dir() and not entry.comment and not entry.extra
                and entry.header_offset == offset and not entry.external_attr & 0x10
                and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                and entry.compress_type in (ZIP_STORED, ZIP_DEFLATED) and entry.flag_bits & ~0x808 == 0
                and 0 < entry.file_size <= expected[name], 'ZIP_MEMBER_ATTRIBUTES')
        z.fp.seek(offset)
        magic, _, flags, method, _, _, crc, compressed, size, n, extra = struct.unpack('<4s5H3I2H', z.fp.read(30))
        require(magic == b'PK\x03\x04' and flags == entry.flag_bits and method == entry.compress_type
                and n == len(name) and not extra and z.fp.read(n) == name.encode('ascii'), 'LOCAL_HEADER_DRIFT')
        offset += 30+n+entry.compress_size
        if flags & 8:
            require((crc, compressed, size) == (0, 0, 0), 'AMBIGUOUS_LOCAL_LENGTHS')
            z.fp.seek(offset)
            magic, crc, compressed, size = struct.unpack('<4s3I', z.fp.read(16))
            require(magic == b'PK\x07\x08', 'INVALID_DATA_DESCRIPTOR')
            offset += 16
        require((crc, compressed, size) == (entry.CRC, entry.compress_size, entry.file_size),
                'ZIP_MEMBER_LENGTH_OR_CRC')
    require(offset == start, 'EXTRA_ZIP_CONTENT')


@contextmanager
def package(path, kind, record):
    expected = LAYOUT[kind]
    require(path.name == record['name'] + '.zip', 'WRONG_ZIP_FILENAME')
    with ordinary(path, sum(expected.values()) + (2 << 20)) as f:
        require(os.fstat(f.fileno()).st_size == record['size_in_bytes'], 'OUTER_ZIP_LENGTH')
        require('sha256:' + file_digest(f, 'sha256').hexdigest() == record['digest'], 'OUTER_ZIP_DIGEST')
        offset = directory(f, len(expected))
        with ZipFile(f) as z:
            layout(z, expected, offset)
            yield z
