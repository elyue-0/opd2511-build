"""Measure two private, unqualified prelink layouts for the enforced build.

There is no installation, EFI handoff or QEMU mode. Staging is allowed only
for a fixed intake whose sole input discrepancy is already under KPI review.
Any successful output is still under static review. No pre-existing map or
object cache is consulted, and no missing-symbol substitute is requested.
"""
import argparse
from dataclasses import dataclass
from hashlib import file_digest
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from build_replay.intake import delayed
from . import prelink as p
from .derive import canonical, need

REVISION = 'b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7'
RECEIPT = '604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5'
METADATA = 'a434a3184a6ab973b72e3e89934ab2ebf6feb493aa38024869d3c499dd7f424f'
RUN = 52137415235
NOCTF = '74c1945cf5881438be55d9679e17c8a1116a98a3ec69b048e9ac273c25ec80af'
DEPENDENCIES = {
    'pair': 'ce27721f0bde26b092a16abdc407ca0b0d6b8085000567376baa1ad4a5aaa67a',
    'apfs': '205274ac400e482c3412fd91dd7f85f92e9942f7a306c07b53bf56a9128d5190',
}
EXPECT = {
    'pair': (831, 53, 147, '5a92d2a132d1bfe538731597eef10a29dab2890184073d65dfef0e300cc79273'),
    'apfs': (1704, 81, 176, '72ec2958943a833f71e7a24f93f971963efa0967725a25613846a8b7df5d65a6'),
}


@dataclass(frozen=True)
class Build:
    run: int
    revision: str
    receipt: str
    metadata: str
    noctf: str
    intake: str
    inputs: str


ORIGINAL = Build(RUN, REVISION, RECEIPT, METADATA, NOCTF,
                 '30ea13daa3e02098f04ebf13db0ae87aa35708690bbc5d2eb57cdedc0b031afb',
                 '690c15a7dd330bf23206231f1c11ae89ae4e714d2b5acf9704f83af5d9e7663c')
DELAYED = Build(delayed.RUN, delayed.REV, delayed.REPORT, delayed.META,
                '4506b442c2db424474ba7348802d9cc4210a9fd3568c4e8dd81a5526814aaf43',
                delayed.INTAKE, 'db7e1bf52b75aba6685e92e5166851bde55962ef6f7430689bbd52b6faf48c84')


def check_profile(build):
    need(build is ORIGINAL or build is DELAYED, 'unregistered strict build')


def digest(path):
    need(path.is_file() and not path.is_symlink(), 'missing or redirected file')
    with path.open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


def validate(row, build=ORIGINAL):
    check_profile(build)
    need(('cold_start' in row) == (build is DELAYED), 'wrong cold entry profile')
    need(row['revision'] == build.revision and row['native_sha256'] == build.noctf and
         row['report_sha256'] == build.receipt and type(row['intake']['attempt']) is int and row['intake'] == {
             'run_id': build.run, 'attempt': 1, 'metadata_sha256': build.metadata}, 'unexpected build')
    need(row['scope'] == 'plaintext_static_review' and row['status'] == 'HOLD' and
         row['holds'] == ['declared_kpi_incomplete'] and row['native_failed'] == [] and
         row['filesets'] == {} and row['physical_handoff'] == row['pid1'] == 'HOLD' and
         row['user_space_authorized'] is row['boot_demonstrated'] is False, 'unexpected review disposition')
    need(set(row['inputs']) == set(EXPECT), 'wrong closure set')
    for role, expected in EXPECT.items():
        data = row['inputs'][role]
        need(canonical(data) == DEPENDENCIES[role] and type(data['missing_strong']) is int and data['missing_strong'] == 0 and
             (data['strong_unique'], data['version_edges'], data['undeclared_kpi_unique'],
              data['undeclared_kpi_sha256']) == expected, 'unreviewed symbol or version dependency')
    need(p.digest(rendered(row).encode()) == build.inputs, 'unreviewed input record')


def rendered(obj):
    return json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+'\n'


def write(path, obj):
    with path.open('x') as f:
        f.write(rendered(obj))


def command(role, dest, address):
    kit = p.LAB/'stock'/('XnuPrelink-'+p.KIT)
    args = [sys.executable, '-B', kit/'emit_prelink.py', '--kernel', dest/p.NATIVE,
            '--prelinked', p.STOCK, '--slide=0', '--page-size', '4096',
            '--early-security-init', p.AMFI+'='+address]
    for name in p.ROOTS[role]:
        args.extend(['--root', name])
    return [*args, '--output', dest/'kernel.macho']


def summarize(folder, record, review, role, pair, build=ORIGINAL):
    check_profile(build)
    need(record['inputs'] == dict(native_sha256=build.noctf, kernelcache_sha256=p.sec.KC_SHA,
                                 entry=p.cc.KERNEL), 'wrong emitter inputs')
    need(record['candidate_written'] is record['mapping_complete'] is True and
         record['runtime_qualified'] is record['loadable'] is record['allow_missing'] is False and
         record['missing'] == record['stubbed'] == {} and record['stub_symbol'] is None,
         'incomplete or unsupported result')
    output = folder/'kernel.macho'
    value, count = digest(output), output.stat().st_size
    need(value == record['candidate_sha256'] and count == record['candidate_bytes'] and
         record['closure'] == review['inputs'][role]['closure'] and record['page_size'] == 4096,
         'output identity or closure differs')
    row = dict(status='MAPPED_ONLY', revision=build.revision, native_sha256=build.noctf, stock_sha256=p.sec.KC_SHA,
               kit=p.KIT, root_count=len(p.ROOTS[role]), rc=0, missing_sites=0, owners=0,
               mapping_complete=True, candidate_written=True, candidate_sha256=value, boot_demonstrated=False)
    if role == 'apfs':
        need(set(pair['closure']) < set(record['closure']), 'missing first-stage providers')
        row.update(roots=list(p.ROOTS[role]), closure_count=len(record['closure']), candidate_bytes=count,
                   added_closure=sorted(set(record['closure']) - set(pair['closure'])),
                   extra_dropped=sorted(set(record['personalities_dropped']) - set(pair['personalities_dropped'])))
    return row


def evaluate(work, products, report, intake, *, build=ORIGINAL):
    check_profile(build)
    need(work.is_absolute() and work.resolve(strict=True) == work and work.is_dir() and
         work.stat().st_uid == os.getuid() and stat.S_IMODE(work.stat().st_mode) == 0o700 and
         not work.is_relative_to(p.ROOT), 'use a private, unredirected directory outside Git')
    need(digest(intake) == build.intake, 'unreviewed encrypted intake')
    params = dict(intake=intake, revision=build.revision, report_sha256=build.receipt,
                  cold_stacks=build is DELAYED)
    initial = p.review(products, report, **params)
    validate(initial, build)
    address = p._locks()
    root = Path(tempfile.mkdtemp(prefix='mapping-', dir=work))
    print(root, flush=True)
    write(root/'input.json', initial)
    outputs, records, maps = {}, {}, set()
    for role in ('pair', 'apfs'):
        stage = root/role
        stage.mkdir(mode=0o700)
        native = stage/p.NATIVE
        with native.open('xb') as f:
            f.write(p.fi._read(products['noctf']))
        need(digest(native) == build.noctf and digest(p.STOCK) == p.sec.KC_SHA and
             p._locks() == address, 'prelink input drift')
        env = dict(PATH='/usr/bin:/bin', HOME=str(stage), TMPDIR=str(stage), LC_ALL='C.UTF-8',
                   PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
        with (stage/'prelink.log').open('xb') as log:
            proc = subprocess.run(command(role, stage, address), cwd=stage, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=600)
        need(proc.returncode == 0, role+' emitter failed')
        records[role] = p._json(stage/'kernel.json')
        row = summarize(stage, records[role], initial, role, records['pair'], build)
        write(stage/'summary.json', row)
        pin = digest(stage/'kernel.map.json')
        maps.add(pin)
        outputs[role] = (stage, row['candidate_sha256'])
        print(role, row['candidate_sha256'], pin, flush=True)
    need(len(maps) == 1 and p.OLD_MAP not in maps, 'different or stale mapping')
    pin = maps.pop()
    write(root/'measurements.json', dict(revision=build.revision, map_sha256=pin, physical_handoff='HOLD',
          outputs={name: value for name, (_, value) in outputs.items()}))
    result = p.review(products, report, **params, outputs=outputs, map_sha256=pin)
    need(result['status'] == result['pid1'] == result['physical_handoff'] == 'HOLD' and
         'declared_kpi_incomplete' in result['holds'], 'inconsistent review scope')
    write(root/'review.json', result)
    print(result['status'], result['holds'])
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('work', 'intake', 'report', *p.fi.ROLES):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--cold-stacks', action='store_true', help='select the reviewed delayed-entry run')
    args = parser.parse_args()
    os.umask(0o077)
    return evaluate(args.work, {k: getattr(args, k) for k in p.fi.ROLES}, args.report, args.intake,
                    build=DELAYED if args.cold_stacks else ORIGINAL)


if __name__ == '__main__':
    raise SystemExit(main())
