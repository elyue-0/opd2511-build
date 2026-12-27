"""Strict, optional cold-entry overlay in a freshly prepared disposable tree."""
import json
import os
import re

from bootstrap_trace import cold_source as cold, linked_stacks
from build_replay.catalog import require
from . import ENFORCED, OBJ

TREE = '60fc7d787db351ffc609e3e94d7636cf3101a113c074915fe45ff8bff32d6ef3'
PROFILE = dict(profile='cold-stacks-v1', strict_sha256=ENFORCED, source_sha256=TREE,
               changed_file=cold.FILE, original_sha256=cold.diagnostic.START_SHA,
               staged_sha256=cold.SOURCE_SHA, normalized_text_sha256=cold.STAGED_SHA)


def original(native, uni, receipt):
    source, _, obj, marker = native._layout(uni/'.cache/xnu-work', uni/OBJ)
    require(native.AFTER == ENFORCED and receipt == native._receipt(source) ==
            json.loads(native.checked(marker)) and marker.stat().st_nlink == 1, 'cold baseline receipt')
    return source, obj, marker, marker.with_name('cold-stacks-v1.json')


def marker_bytes(receipt):
    return json.dumps(dict(PROFILE, workspace=receipt['workspace']), sort_keys=True).encode()


def identity(native, source):
    files, headers = native._manifest(source, TREE)
    require(files[cold.FILE] == cold.SOURCE_SHA and
            native.canonical({**files, **headers, cold.FILE: cold.diagnostic.START_SHA}) == ENFORCED,
            'unexpected additional source change')


def prepare(native, uni, report):
    receipt = report['policy_restore']
    source, obj, _, marker = original(native, uni, receipt)
    require('cold_stacks' not in report and not os.path.lexists(marker) and not os.path.lexists(obj) and
            (not obj.parent.exists() or not any(obj.parent.iterdir())), 'cold stack workspace reused')
    files, headers = native._manifest(source, ENFORCED)
    start = source/cold.FILE
    require(start.lstat().st_nlink == 1 and files[cold.FILE] == cold.diagnostic.START_SHA,
            'shared or unexpected cold source')
    data = cold.staged(native.checked(start, files[cold.FILE])).encode()
    require(native.canonical({**files, **headers, cold.FILE: native.digest(data)}) == TREE,
            'unexpected cold tree')
    with marker.open('xb') as output:
        native._write(start, data)
        identity(native, source)
        output.write(marker_bytes(receipt))
    report['cold_stacks'] = dict(PROFILE)


def provenance(native, uni, report, saved):
    source, obj, baseline, marker = original(native, uni, saved)
    require(report.get('cold_stacks') == PROFILE and native.checked(marker) == marker_bytes(saved)
            and marker.stat().st_nlink == (source/cold.FILE).stat().st_nlink == 1
            and marker.stat().st_mtime_ns >= max(baseline.stat().st_mtime_ns, (source/cold.FILE).stat().st_mtime_ns),
            'missing cold source provenance')
    return source, obj, marker


def verify(native, uni, report, *, platform_inputs=False):
    from . import platform_inputs as board
    saved = report.get('policy_restore')
    report['policy_restore'] = dict(stage='HOLD', status='HOLD')
    source, obj, marker = provenance(native, uni, report, saved)
    require(type(platform_inputs) is bool and platform_inputs == ('platform_inputs' in report),
            'wrong platform profile')
    if platform_inputs:
        marker = board.verify(native, source, marker, report, saved)
    else:
        identity(native, source)
    names = native.link_inputs(obj, native.generated(obj))
    if platform_inputs:
        require(board.OBJECTS.issubset(names), 'missing platform objects')
    detail = native._objects(obj, names, marker.stat().st_mtime_ns)
    require(detail['groups'] == 8 and detail['objects'] == 1086 and
            json.dumps(detail['initial_values']) == '[1, 1, 1]' and
            re.fullmatch('[0-9a-f]{64}', detail['object_manifest_sha256']), 'incomplete policy verification')
    report['policy_restore'] = dict(saved, **detail, stage='OBJECTS_VERIFIED',
                                    source_sha256=board.TREE if platform_inputs else TREE)


def linked(path, expected, *, platform_inputs=False):
    data = path.read_bytes()
    require(cold.diagnostic.sha(data) == expected, 'cold link changed')
    if platform_inputs:
        from . import platform_inputs as board
        board.linked(data)
    return linked_stacks.audit(data)
