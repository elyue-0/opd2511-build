"""Read only pinned source, release evidence JSON and public XNU compile settings."""
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
WS = HERE.parents[1]
WORK = WS / 'm1-work'
SEED = WORK / 'peripherals/seed'
CACHE = WORK / 'peripherals/cache'
B33 = WS / 'b33-xnu-work/b33-49gdmrso/UniXNU'
B31 = WS / 'b31-llvm-work/install/bin'
KERNEL = WORK / 'kernel/52076903323/mach.opd2511.standalone'
BOARD = WS / 'upstream-references/canoe-kernel/board/opd2511/package'
PINS = HERE.parent / 'peripherals/pins.json'
PINS_SHA = '81bc9b0936df38f6550563f314f32b02b3a3ba84978e6f33246d10703ccfa3a8'
KERNEL_SHA = 'f9c8e4f5a2c50b4b5723ebd8371dbcdb6669dfdc74ac52e2d927ad55174e7b71'
CLANG_SHA = 'e01d984c6a5dc0e76c210802434a4665ca1b0183035e9b8424ae7d17e3577c00'
ENTRY = {'adreno840': 'IcelandGpuPower', 'touch': 'IcelandTouchProbe'}
KITS = {
    'Adreno740': ['NativeAdreno' + stem + '.cpp' for stem in
                  'Cpu GmuContext GmuMemory Memory Pool SmmuContext SmmuMemory Vm Submit Preempt UserClient Publish Accelerator'.split()]
                 + ['NativeGpuTrace.inc'],
    'AdrenoFirmware': ['AdrenoHfi.c', 'AdrenoFirmware.c'],
    'AdrenoPM4': ['AdrenoPM4.c'],
    'ArmSmmu4K': ['ArmSmmu4K' + s + '.c' for s in ('', 'Audit', 'Context', 'Live', 'Mmio', 'Program', 'Streams', 'TableMemory')],
    'QcomGeniSpi': ['GeniSpi.c'],
    'AdrenoMetal': [],
}
# The other board blobs are already locked in peripherals/pins.json.
EXTRA = {
    'adreno840/IcelandCmdDb.c': 'f32cb966ea57fec0ee5f0e88fce1dc51f8816a16',
    'adreno840/IcelandGmu.c': 'f672b5d6f10b91d46301f23938adb5bc2456ef03',
    'adreno840/IcelandHfi.c': 'abe49b8c814723adefbc7fc7c46a3d046590d2bb',
    'adreno840/NativeAdrenoCpInit.cpp': 'a0e31a78ac93efa303207bf82ee4d9fc247e0d45',
    'adreno840/NativeAdrenoGpuContext.cpp': 'aec1e1455a489cab188d7a270351f34fe3bd8606',
    'adreno840/NativeAdrenoIrq.cpp': 'fcfc709f2011ff4a52cb528744f871287df728be',
    'adreno840/NativeAdrenoRing.cpp': '4ecddbf4d9448dbf301bd22c0bfc40bbefda8258',
    'adreno840/NativeAdrenoTimer.cpp': '0749b70556f94a082a9180e056f93568483c1c6d',
    'touch/IcelandNvtProtocol.c': '7fee445fcff55394a4b5610ef2286ca59098460f',
    'touch/IcelandHidProbe.cpp': '8911b56ec34e488bd9533ed5c2f847dce252d768',
}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, 'digest drift: ' + path.name)
    return data


def tree(repo, pin):
    def git(*args):
        return subprocess.check_output(
            ['git', '--git-dir', CACHE / repo, *args], text=True,
            env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_NO_REPLACE_OBJECTS='1'))
    commit = pin['commit']
    check(git('rev-parse', commit + '^{tree}').strip() == pin['tree'], 'tree drift: ' + repo)
    files = {}
    for line in git('ls-tree', '-r', commit).splitlines():
        attrs, name = line.split('\t', 1)
        mode, kind, oid = attrs.split()
        if mode in ('100644', '100755', '160000'):
            files[name] = oid
    return files


def stage(out, sources, pins):
    """Copy only locked source/header blobs. Never include an unverified search path."""
    def copy(src, dst, oid):
        data = src.read_bytes()
        check(hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() == oid, 'blob drift: ' + str(src))
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(data)

    for name, oid in {**pins['board'], **EXTRA}.items():
        if name.split('/')[0] in ENTRY:
            copy(BOARD / name, out / name, oid)

    kits = dict(pins['sources'])
    kits['AdrenoMetal'] = {'commit': 'a28c12ee2abee7ad6297c43f54a2629a6c3c33d1',
                            'tree': '2aa714239e4213c18b7b5ea89b29c49f54ec4121'}
    parent = tree('UniXNU', kits['UniXNU'])
    for repo, units in KITS.items():
        pin = kits[repo]
        check(parent[pin.get('path', 'drivers/' + repo)] == pin['commit'], 'submodule drift: ' + repo)
        files = tree(repo, pin)
        for src in sorted((SEED / repo).glob('*.h')):
            copy(src, out / repo / src.name, files[src.name])
        for name in units:
            copy(sources / repo / name, out / repo / name, files[name])


def extract(log, name):
    # Ignore the logged executable, filesystem paths, and all other arguments.
    candidates = [s for s in log.splitlines() if 'B42_TRANSITIVE_UNIT ' in s and
                  name + '.cpp' in s and 'Command' in s]
    check(len(candidates) == 1, 'B42 command: ' + name)
    reason = json.loads(candidates[0].split('B42_TRANSITIVE_UNIT ', 1)[1])['reason']
    argv = ast.literal_eval(reason[reason.index('['):reason.rindex(']')+1])
    check(argv.count('-fc++-static-destructors=none') == 1, 'B42 static destructors')
    return [k + argv[i+1] for i, k in enumerate(argv[:-1]) if k in ('-D', '-U')]


def load(evidence):
    pins = json.loads(pinned(PINS, PINS_SHA))
    with ZipFile(evidence / 'peripherals-52076903323.zip') as archive:
        raw = archive.read('result.json')
    check(sha(raw) == '55cf8d4f895e19125354c2a9d2a44fdd500894938947b53630895fbfd59e8814', 'Apple archive')
    apple = json.loads(raw)
    check(apple['status'] == 'OBJECTS_PASS' and apple['linked'] is False and
          apple['target'] == 'arm64e-apple-ios27.0' and apple['pins_sha256'] == PINS_SHA, 'Apple result')
    log = pinned(evidence / 'b42-job-160889990466.log',
                 'b760d448438ccaa9359a9515549bf8c5ccf35feb6aa4b822696e8356981c8576').decode()
    macros = {k: extract(log, v) for k, v in ENTRY.items()}
    facts = json.loads(pinned(evidence / 'board-facts.json',
                             '7f8a6161e7eb6a3654952f6784cd920166474adb9da92a74fb9237c03b07169b'))
    gpu = json.loads(pinned(evidence / 'gpu-plan.json',
                            '9a370f595fd864ac9f28ab988c26e7e2fc20d47665d7462bbd70223bd096eb99'))
    touch = json.loads(pinned(evidence / 'touch-parser.json',
                              '7b31cd0e3df92cd8ce4676108159095415fae6dd736b4acd76e4284b7d2e6536'))
    check(facts['gpu'] == 'Adreno840v2' and facts['touch'] == 'NT36536' and
          facts['panel'] == '2400x3392' and facts['touch_spi_hz'] == 12000000 and
          facts['capture'] == touch['dtb_sha256'] and touch['identical'] and touch['crc_matches'],
          'board evidence')
    check(not gpu['package_compatible'] and not gpu['firmware_qualified'] and
          not touch['signed_image_qualified'], 'unexpected qualification')
    pinned(KERNEL, KERNEL_SHA)
    for program in ('clang', 'clang++'):
        pinned(B31 / program, CLANG_SHA)
    return pins, apple['units'], macros, gpu['inputs']
