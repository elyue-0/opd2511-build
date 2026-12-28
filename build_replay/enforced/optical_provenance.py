"""Bind the three optical diagnostic sources to a fresh strict platform build."""
from copy import deepcopy
import json
import os
import re

from build_replay.catalog import require
from . import platform_inputs as board, stacks

BEFORE = {
    stacks.cold.FILE: stacks.cold.SOURCE_SHA,
    'osfmk/arm/arm_init.c': board.AFTER['osfmk/arm/arm_init.c'],
    'pexpert/arm/pe_identify_machine.c': board.AFTER['pexpert/arm/pe_identify_machine.c'],
}
AFTER = {
    'osfmk/arm64/start.s': 'ddbb736d298cb29617defce637d33d2078b2e2e04ca2eb96537d0400ad56cce2',
    'osfmk/arm/arm_init.c': '42de72926249e4ec0bac9589d52883b4b18642e039026ef44c67a681fa4808b7',
    'pexpert/arm/pe_identify_machine.c': '38bd8812836427566eb480f2c6011dda89de3b7db72ddddaecb1b9b03ab058e9',
}
TREE = '23f2f05ecaffaa8521d6fc06d2a5efc1708e463f2a3007b90b400a7298da493b'
PROFILE = dict(profile='optical-v2', parent_sha256=board.TREE, source_sha256=TREE, staged=AFTER)


def marker_bytes(saved):
    return json.dumps(dict(PROFILE, workspace=saved['workspace']), sort_keys=True).encode()


def identity(native, source):
    files, headers = native._manifest(source, TREE)
    require(AFTER.keys() == BEFORE.keys() and all(files[name] == pin != BEFORE[name]
            for name, pin in AFTER.items()), 'unexpected optical sources')
    platform = {**files, **headers, **BEFORE}
    cold = {**platform, **board.BEFORE}
    require(all(platform[name] == pin and (source/name).lstat().st_nlink == 1
                for name, pin in {**board.AFTER, **BEFORE}.items()) and
            native.canonical(platform) == board.TREE and native.canonical(cold) == stacks.TREE and
            native.canonical({**cold, stacks.cold.FILE: stacks.cold.diagnostic.START_SHA}) == native.AFTER,
            'unexpected optical parent trees')


def prepare(native, uni, report):
    from . import optical_source
    saved = report['policy_restore']
    source, obj, cold = stacks.provenance(native, uni, report, saved)
    platform = board.verify(native, source, cold, report, saved)
    marker = platform.with_name('optical-v2.json')
    require('optical' not in report and not os.path.lexists(marker) and not os.path.lexists(obj)
            and (not obj.parent.exists() or not any(obj.parent.iterdir())), 'optical workspace reused')
    changes = {name: optical_source.derive(name, native.checked(source/name, pin))
               for name, pin in BEFORE.items()}
    require(all(type(data) is bytes for data in changes.values()) and
            {name: native.digest(data) for name, data in changes.items()} == AFTER,
            'optical postimage drift')
    with marker.open('xb') as output:
        for name, data in changes.items():
            native._write(source/name, data)
        identity(native, source)
        output.write(marker_bytes(saved))
    report['optical'] = deepcopy(PROFILE)


def verify(native, uni, report):
    saved = report.get('policy_restore')
    report['policy_restore'] = dict(stage='HOLD', status='HOLD')
    source, obj, baseline, cold = stacks.original(native, uni, saved)
    platform = cold.with_name('platform-inputs-v1.json')
    marker = cold.with_name('optical-v2.json')
    previous = baseline.stat().st_mtime_ns
    for key, path, profile, content in (
            ('cold_stacks', cold, stacks.PROFILE, stacks.marker_bytes(saved)),
            ('platform_inputs', platform, board.PROFILE, board.marker_bytes(saved)),
            ('optical', marker, PROFILE, marker_bytes(saved))):
        stamp = path.lstat()
        require(report.get(key) == profile and native.checked(path) == content
                and stamp.st_nlink == 1 and stamp.st_mtime_ns >= previous, 'missing provenance: ' + key)
        previous = stamp.st_mtime_ns
    # Only unchanged files retain their original platform timestamp barrier.
    require(all((source/name).lstat().st_mtime_ns <= platform.stat().st_mtime_ns
                for name in board.AFTER.keys() - BEFORE.keys()) and
            all((source/name).lstat().st_mtime_ns <= previous for name in BEFORE),
            'late optical source change')
    identity(native, source)
    names = native.link_inputs(obj, native.generated(obj))
    require(board.OBJECTS.issubset(names) and 'osfmk/DEVELOPMENT/start.o' in names,
            'missing optical or platform objects')
    detail = native._objects(obj, names, previous)
    require(detail['groups'] == 8 and detail['objects'] == 1086 and
            json.dumps(detail['initial_values']) == '[1, 1, 1]' and
            re.fullmatch('[0-9a-f]{64}', detail['object_manifest_sha256']), 'incomplete policy verification')
    report['policy_restore'] = dict(saved, **detail, stage='OBJECTS_VERIFIED', source_sha256=TREE)
