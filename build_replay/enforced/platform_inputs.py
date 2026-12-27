"""Bind the board's optional clocks and aligned DRAM reads to a new cold tree."""
from copy import deepcopy
import json
import os
from pathlib import Path
from struct import iter_unpack
import subprocess
from tempfile import TemporaryDirectory

from build_replay.catalog import ROOT, require
from source_checks.macho import Image
from . import stacks

TREE = '8e89f09434b5700180a107fe930e25c812aba1243fe2d669ecbc94f80aee7a08'
PATCHES = {
    'board_timing/optional-clocks.patch': '9de23da190555a873530dd03426b8ebe253961977812a25df09d8a591adff7d5',
    'boot_contract/dram-alignment.patch': '5dcc929f981d30c360e36e446017e1caf3de99a081b53f3a04096514074c8708',
}
BEFORE = {
    'pexpert/arm/pe_identify_machine.c': '80ff81658a0fc10e4e216b4d74b6f73a0c398c3bb5e8088e2b23a84ea052d83b',
    'bsd/kern/kern_mib.c': '44c4406e8b18c35f5fcc6a6b6013db4121e7b6913a758fe824fee15e95a4b8f7',
    'iokit/Kernel/IOCPU.cpp': '832013e8681fab08cc9552a060a631786b372716a3b78ef3ed1b1edf544a9d13',
    'iokit/Kernel/IOPlatformExpert.cpp': 'c5783c32c125aa1d3245acda1edba91f6284c9271c0374b307c8140b5c34a7b5',
    'osfmk/arm/arm_init.c': '6ed63f2c48f6a307a4ec00c583016e5f3f94742a119318f57d891f28a8cb23fb',
}
AFTER = {
    'pexpert/arm/pe_identify_machine.c': 'c2cb73b226f91218d905adb022f9717decef29d3a91d36b2571e3ac58a163bc2',
    'bsd/kern/kern_mib.c': '3b33df4ef5008d51285471116a1c612bf1bdcdbcee10820856c9747803b999a7',
    'iokit/Kernel/IOCPU.cpp': '301e9c8681be05a94c2baab124daa666fdd55cda7b030b86b7bf1a7eb0638a9f',
    'iokit/Kernel/IOPlatformExpert.cpp': 'd605d7ec1f43db7824404a82f076c2f97c31966c90d01c88ce5ab992ffc14b53',
    'osfmk/arm/arm_init.c': '3865547a7f7464f2a640de3d81aa87a014c41e8ef6c35bd8185c308f6bbd270e',
}
PROFILE = dict(profile='platform-inputs-v1', parent_sha256=stacks.TREE, source_sha256=TREE,
               patches=PATCHES, staged=AFTER)
OBJECTS = {'pexpert/DEVELOPMENT/pe_identify_machine.o', 'bsd/DEVELOPMENT/kern_mib.o',
           'iokit/DEVELOPMENT/IOCPU.cpo', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo',
           'osfmk/DEVELOPMENT/arm_init.o'}


def select(cold_stacks, platform_inputs):
    require(type(platform_inputs) is bool and type(cold_stacks) is bool and
            (not platform_inputs or cold_stacks), 'platform inputs require cold stacks')


def marker_bytes(saved):
    return json.dumps(dict(PROFILE, workspace=saved['workspace']), sort_keys=True).encode()


def staged(native, source):
    """Apply only reviewed patch bytes in a private five-file copy outside the checkout."""
    with TemporaryDirectory(dir=source.parent) as folder:
        work = Path(folder)
        for name, pin in BEFORE.items():
            path = source/name
            require(path.lstat().st_nlink == 1, 'shared platform source')
            (work/name).parent.mkdir(parents=True, exist_ok=True)
            (work/name).write_bytes(native.checked(path, pin))
        for name, pin in PATCHES.items():
            subprocess.run(['/usr/bin/git', 'apply', '--no-index', '--whitespace=error', '-'],
                           cwd=work, input=native.checked(ROOT/name, pin), check=True, timeout=20,
                           env=dict(LC_ALL='C', PATH='/usr/bin:/bin', GIT_CONFIG_NOSYSTEM='1',
                                    GIT_CONFIG_GLOBAL=os.devnull, GIT_CEILING_DIRECTORIES=str(work.parent)))
        require(native.d.inventory(work) == AFTER, 'platform output drift')
        return {name: native.checked(work/name, pin) for name, pin in AFTER.items()}


def identity(native, source):
    files, headers = native._manifest(source, TREE)
    require(all(files[name] == pin and (source/name).stat().st_nlink == 1 for name, pin in AFTER.items())
            and native.canonical({**files, **headers, **BEFORE}) == stacks.TREE,
            'unexpected platform source changes')


def prepare(native, uni, report):
    saved = report['policy_restore']
    source, obj, cold = stacks.provenance(native, uni, report, saved)
    marker = cold.with_name('platform-inputs-v1.json')
    require('platform_inputs' not in report and not os.path.lexists(marker) and not os.path.lexists(obj)
            and (not obj.parent.exists() or not any(obj.parent.iterdir())), 'platform workspace reused')
    stacks.identity(native, source)
    changes = staged(native, source)
    with marker.open('xb') as output:
        for name, data in changes.items():
            native._write(source/name, data)
        identity(native, source)
        output.write(marker_bytes(saved))
    report['platform_inputs'] = deepcopy(PROFILE)


def verify(native, source, cold, report, saved):
    marker = cold.with_name('platform-inputs-v1.json')
    require(report.get('platform_inputs') == PROFILE and native.checked(marker) == marker_bytes(saved)
            and marker.stat().st_nlink == 1 and marker.stat().st_mtime_ns >= max(
                cold.stat().st_mtime_ns, *((source/name).stat().st_mtime_ns for name in AFTER)),
            'missing platform source provenance')
    identity(native, source)
    return marker


def linked(data):
    """Require a real CNTFRQ read in the PE routine and updated diagnostic paths."""
    image = Image(data, {'_pe_identify_machine', '_arm_init'})
    start = image.symbols['_pe_identify_machine']
    size = min(a for a in image.defined if a > start) - start
    code = image.read(('__TEXT_EXEC', '__text'), start, size)
    reads = [offset * 4 for offset, (op,) in enumerate(iter_unpack('<I', code))
             if op & ~31 == 0xd53be000 and op & 31 != 31]
    require(len(reads) == 1, 'platform CNTFRQ read')
    for text in (b'OPD2511 counter disagrees with CNTFRQ_EL0', b'OPD2511 multiple running CPUs',
                 b"Missing or invalid 'dram-base' entry", b"Missing or invalid 'dram-size' entry"):
        require(text in data, 'missing platform diagnostic')
    return dict(cntfrq_offset=reads[0], runtime_checked=False)
