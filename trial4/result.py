"""Offline cross-check of the fourth field trial. Never opens a device or sends a command."""
from argparse import ArgumentParser
from hashlib import file_digest, sha256
import json
from pathlib import Path

from android_return import review as android
from board_storage import slot_audit
from entry_transport import fourth
from trial4 import proof
from trial4.framing import check, VIDEO

# sha256sum lines of all 143 original receipts and GPT files, sorted relative
# to the trial root, without the separately bound video and generated reports.
RECEIPTS = '8766f288e1066162c966e3bba494dc00a29b991f4a45a312f2e81ff3c05da830'
PRETEST = '4ab2a8e68b4e5d51bd7ea3eea97195d088c30a9190d564ed0ca3f6f6ed04745b'
GENERATED = {'README.md', 'result.json', 'SHA256SUMS'}


def digest(path):
    check(path.is_file() and not path.is_symlink(), 'non-regular input')
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def originals(folder):
    count = 0
    h = sha256()
    for p in sorted(folder.rglob('*'), key=lambda p: p.relative_to(folder).as_posix()):
        rel = p.relative_to(folder).as_posix()
        check(not p.is_symlink(), 'symlink in trial evidence')
        if p.is_dir() or rel in GENERATED or rel == VIDEO.name:
            continue
        check(p.is_file() and 0 < p.stat().st_size < 1 << 20, 'receipt scope')
        h.update(f'{digest(p)}  ./{rel}\n'.encode('ascii'))
        count += 1
    check(count == 143 and h.hexdigest() == RECEIPTS, 'receipt set changed')
    return count


def pretest(folder):
    index = folder/'SHA256SUMS'
    check(digest(index) == PRETEST, 'trial review index')
    names = set()
    for row in index.read_text().splitlines():
        expected, name = row.split('  ./')
        check(name not in names and digest(folder/name) == expected, 'pretest evidence drift')
        names.add(name)
    check(len(names) == 27 and 'transport/boot.img' in names, 'pretest extent')
    return len(names)


def snapshot(folder, name):
    hits = list((folder/(name+'-metadata')).glob('gpt/snapshot-*/audit-v2-*.json'))
    check(len(hits) == 1, 'missing or ambiguous GPT endpoint')
    return hits[0]


def pair(row, stamp):
    p = row['pair']
    check(row['device_access'] is False and row['boot_authorized'] is False
          and row['metadata_pieces'] == 30 and row['partition_entries'] == 156
          and p['between'] == slot_audit.instant(stamp).isoformat()
          and p['slot_suffixes'] == ['_a', '_a'] and p['endpoints_equal'] is True
          and p['changed_pieces'] == [] and p['changed_attributes'] == []
          and p['absence_of_intermediate_writes_proven'] is False, 'GPT comparison failed')
    return p['before_manifest'], p['after_manifest']


def endpoints(folder, records, evidence, host):
    audits = [snapshot(folder, n) for n in ('baseline', 'after', 'returned')]
    times = (host['transition']['started'], host['manual']['recorded'],
             host['manual']['attempt_consumed'], host['manual']['client_completed'])
    links = []
    for n, stamp in enumerate(times):
        k = min(n, 1)
        row = slot_audit.review(records, evidence, audits[k], audits[k+1], stamp)
        if n < 2:
            label = ('transition', 'manual')[n]
            saved = android.load(folder/f'gpt-pair-{label}.json')
            check(json.dumps(saved, sort_keys=True) == json.dumps(row, sort_keys=True), 'saved GPT result')
        links.append(pair(row, stamp))
    check(links[0][1] == links[1][0] and links[1] == links[2] == links[3]
          and len(set(sum(links, ()))) == 3, 'three distinct consecutive endpoints required')
    return dict(endpoints=3, pairs_equal=2, luns=6, pieces_per_endpoint=30,
                attribute_rows_per_endpoint=156, brackets_transport=True,
                full_disk=False, absence_of_intermediate_writes_proven=False)


def correlate(host, camera):
    image = camera['linked']['transfer']
    b = camera['linked']['board']
    manual = host['manual']
    check(host['trial'] == 4 and host['remaining'] == host['retries'] == 0
          and host['physical_authorization'] is False and camera['authorization'] is False
          and camera['physical_authorization_remaining'] == 0, 'closed scope')
    check(manual['send_okay_count'] == manual['boot_okay_count'] == 1
          and manual['planned_bytes'] == image['bytes'] == fourth.SPEC.image_bytes
          and image['bytes'] <= manual['reported_max_bytes']
          and image['sha256'] == fourth.SPEC.image_sha
          and b['panel_id'] == hex(fourth.SPEC.panel) and b['log_id'] == hex(fourth.SPEC.log),
          'host and measured image disagreement')
    check(camera['status'] == 'COLD_ENTRY_OPTICAL_CORROBORATION'
          and camera['calibrated_rgb'] is False and camera['raw_pc_read'] is False
          and camera['terminal_wait_verified'] is False and camera['arm_init_verified'] is False
          and camera['boot_to_userspace'] is False, 'unsupported optical scope')
    groups = camera['moving_luma']['crc_groups']
    check(all(g['raw'] == camera['native']['stable'][k]['raw']
              for g, k in zip(groups, (0, 0, 1, 2, 2), strict=True)), 'packet inconsistency')
    counts = [sum(g['count'] for g in gs) for gs in (groups[:2], groups[2:3], groups[3:])]
    check(counts == [338, 32, 613] and sum(counts) == camera['moving_luma']['valid'],
          'unexpected optical support')
    return dict(cyan=counts[0], orange=counts[1], yellow=counts[2])


def review(folder=VIDEO.parent, root=proof.ROOT, evidence=proof.PACKAGE.parents[1],
           records=android.RESCUE.parents[1], backup=android.RESCUE):
    receipts = originals(folder)
    bundle = evidence/'entry-d6681808-review'
    tested = pretest(bundle)
    host = fourth.review(folder)
    ref = android.history(evidence.parent/android.TRIAL.name)
    for n in ('baseline', 'after', 'returned'):
        android.inventory(android.load(folder/(n+'.json'))['android'], ref)
    size = android.images(backup, ref)
    check(size == 708337664 and host['android']['equal_properties'] == len(ref['properties'])
          and host['android']['equal_selected_partitions'] == len(ref['hashes']), 'backup extent')
    gpt = endpoints(folder, records, evidence, host)
    camera = proof.review(root, folder/VIDEO.name, bundle/'transport')
    counts = correlate(host, camera)
    return dict(trial=4, finding='M2_XNU_COLD_ENTRY_OPTICAL', physical_authorization=False,
                remaining=0, retries=0, verified_pretest_files=tested, original_receipts=receipts,
                verified_modified_android_backup_bytes=size, gpt=gpt, host=host,
                crc_valid_frames=counts, camera=camera,
                limits=['One recording, two readers. Original RGB calibration failed.',
                        'No independent board PC, kernel memory dump, or wire digest.',
                        'Manual reset reported by owner. No host to camera clock synchronization.',
                        'No evidence of board arm_init, MMU enable, PID 1, or persistent storage safety.'])


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=VIDEO.parent)
    parser.add_argument('--root', type=Path, default=proof.ROOT)
    parser.add_argument('--evidence', type=Path, default=proof.PACKAGE.parents[1])
    parser.add_argument('--records', type=Path, default=android.RESCUE.parents[1])
    parser.add_argument('--backup', type=Path, default=android.RESCUE)
    print(json.dumps(review(**vars(parser.parse_args())), indent=2))
