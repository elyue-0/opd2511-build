"""The diskless B36 provider subset, built against this job's enforced XNU objects."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from build_replay.catalog import ROOT, digest, jsonsha, regular, require
from build_replay.runner import TARGET
from . import DERIVED, HOOKS, OBJ, PINS, b35, check_patch_list, link

ARCHIVES = {
    'ArmCpu': 'armcpu/libArmCpu.a',
    'ArmDTPlatform': 'armdt-platform/libArmDTPlatform.a',
    'corecrypto-plain': 'corecrypto-2023/libcorecrypto_kernel_noasm.a',
    'corecrypto-namespace': 'corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a',
    'libpthread': 'libpthread-kernel/libpthread_kernel.a',
}
PTHREAD = 'build/libpthread-kernel/source_pthread_bootstrap.o'
FIRE = '.cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a'
WFI = {'_arm64_platform_idle_enter_hook', '_arm64_platform_idle_resume_hook',
       '_native_external_display_active', '_native_legacy_panel_off',
       '_sheng_sched_has_active_gpu_render', '_sheng_system_sleeping'}
PROVIDES = {'ArmCpu': HOOKS - {'_corecrypto_kext_start'}, 'ArmDTPlatform': {'__ZTV13ArmDTPlatform'},
            'corecrypto-namespace': {'_corecrypto_kext_start'}, 'libpthread': {'_source_pthread_bootstrap'}}


def stage(rd):
    pins = json.loads((ROOT / 'b36/providers.json').read_bytes())
    staging = rd / 'provider-checkouts'
    staging.mkdir()
    uni = rd / 'unixnu'
    for key in PINS:
        pin = pins[key]
        b35.LOCK['pins'][key] = pin
        dest = uni / pin['dest']
        require(dest.resolve() == dest and dest.parent in (uni / 'drivers', uni / 'refer'), 'provider path')
        dest.parent.mkdir(exist_ok=True)
        source = b35.checkout(staging, key)
        if dest.exists():
            require(dest.is_dir() and not any(dest.iterdir()), 'provider already present')
            dest.rmdir()
        source.rename(dest)
    return {k: pins[k]['commit'] for k in PINS}


def optional(path):
    return ('/iPhoneOS.platform/Developer/SDKs/' in path and
            path.endswith(('/usr/local/include/iBoot', '/PrivateHeaders/AppleFeatures')) and
            not Path(path).exists())


@contextmanager
def driver_recipe(recipe):
    """B36's two absent optional include roots only, scoped to the driver builds."""
    original = regular(recipe).read_bytes()
    record = json.loads(original.strip().rstrip(b','))
    args = record['arguments']
    kept, removed = [], []
    i = 0
    while i < len(args):
        value = args[i]
        if value in ('-I', '-isystem', '-iquote', '-idirafter') and i+1 < len(args) and optional(args[i+1]):
            removed.extend(args[i:i+2])
            i += 2
            continue
        if value.startswith('-I') and optional(value[2:]):
            removed.append(value)
        else:
            kept.append(value)
        i += 1
    try:
        if removed:
            record['arguments'] = kept
            recipe.write_text(json.dumps(record) + '\n')
        yield dict(original=sha256(original).hexdigest(), selected=digest(recipe), absent_sdk_includes=removed)
    finally:
        if removed:
            recipe.write_bytes(original)
        require(regular(recipe).read_bytes() == original, 'provider changed the XNU recipe')


def build(uni, env, logs, report, changes):
    obj = uni / OBJ
    require(not os.path.lexists(uni/'build/xnu/checkpoints'), 'foreign symbol source')
    rows = report['providers'] = {}

    def compile_one(name, script, *args):
        report['phase'] = 'provider ' + name
        check_patch_list(uni.parent, env)
        target = uni / 'build' / ARCHIVES[name]
        require(not os.path.lexists(target), 'existing provider output')
        # kernel_names() resolves relative link.filelist entries against the cwd.
        command = [sys.executable, uni / 'scripts' / script, *args]
        rc, _ = link.run(command, obj, env, logs / (name + '.log'))
        require(rc == 0, 'provider build failed ' + name)
        arch = subprocess.check_output(['xcrun', 'lipo', '-archs', target], text=True).strip()
        require(arch == 'arm64e' and target.stat().st_size > 8, 'provider archive type ' + name)
        definitions = link.names(target, '-U')
        require(PROVIDES.get(name, set()) <= definitions, 'missing provider exports ' + name)
        rows[name] = dict(sha256=digest(target), arch=arch, log_sha256=digest(logs / (name + '.log')))
        return target

    with driver_recipe(obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json') as delta:
        report['driver_recipe'] = delta
        cpu = compile_one('ArmCpu', 'build-arm-driver.py', 'ArmCpu')
        old = link.names(cpu, '-u')
        cpu.rename(logs / 'pre-wfi.a')
        rows['pre-wfi'] = rows.pop('ArmCpu')
        (logs / 'ArmCpu.log').rename(logs / 'pre-wfi.log')
        derived = dict(source_changes=changes, armcpu_blob=link.armcpu(uni / 'drivers/ArmCpu'))
        require(jsonsha(derived) == DERIVED and derived == json.loads((ROOT/'m1/derived.json').read_bytes()),
                'ArmCpu derivation drift')
        report['derived'] = DERIVED
        cpu = compile_one('ArmCpu', 'build-arm-driver.py', 'ArmCpu')
        remaining = link.names(cpu, '-u')
        require(WFI <= old - remaining and '_arm64_platform_sleep_hook' in remaining, 'WFI provider imports')
        compile_one('ArmDTPlatform', 'build-arm-driver.py', 'ArmDTPlatform')

    for variant, flags in (('plain', []), ('namespace', ['--namespace'])):
        archive = compile_one('corecrypto-' + variant, 'build-corecrypto-14.py', *flags)
        filename = 'build-report-namespaced.json' if flags else 'build-report.json'
        result = json.loads((archive.parent / filename).read_bytes())
        require(result['failures'] == 0 and result['source_revision'] == report['pins']['corecrypto-2023']
                and result['archive_sha256'] == digest(archive) and result['target'] == TARGET
                and result['namespace_isolated'] is bool(flags)
                and result['compiled_sources'] == result['object_architecture_and_deployment_audited']
                == len(result['objects']) > 0 and all(r['exit_code'] == 0 for r in result['objects']),
                'corecrypto provider audit')
    archive = compile_one('libpthread', 'build-libpthread-kernel.py')
    pthread = json.loads((archive.parent / 'report.json').read_bytes())
    require(pthread['revision'] == report['pins']['libpthread'] and pthread['target'] == TARGET and
            pthread['target_audited'] is True and pthread['sources'] == 3 and not pthread['missing_kernel_names'],
            'libpthread provider audit')
    report['pthread_bootstrap'] = b35.macho(regular(uni / PTHREAD))
    verify(uni, report)


def verify(uni, report):
    require(set(report['pins']) == set(PINS) and set(report['providers']) == set(ARCHIVES) | {'pre-wfi'},
            'incomplete provider set')
    for key, path in ARCHIVES.items():
        require(digest(uni / 'build' / path) == report['providers'][key]['sha256'], 'provider changed ' + key)
    require(digest(uni / PTHREAD) == report['pthread_bootstrap']['sha256'] and
            digest(uni / FIRE) == report['bootstrap']['firehose']['sha256'], 'provider inputs changed')
