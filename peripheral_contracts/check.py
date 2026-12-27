#!/usr/bin/env python3
"""Offline A840 and NT36536 object and host checks. Never links a kernel."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile

from host import host
from scanout import trial
from inputs import B31, B33, CLANG_SHA, HERE, WORK, KITS, ENTRY, KERNEL, KERNEL_SHA, check, load, stage, sha
from symbols import examine, compare, dependencies, check_tables

STATIC = '-fc++-static-destructors=none'


def arguments(out, macros, cpp):
    fakeroot = B33 / '.cache/fakeroot'
    framework = fakeroot / 'System/Library/Frameworks/Kernel.framework/Versions/A'
    system = [B33 / 'build/xnu/obj/EXPORT_HDRS' / k
              for k in 'iokit osfmk bsd libkern pexpert libsa security san'.split()]
    system += [B33 / '.cache/xnu-work/EXTERNAL_HEADERS', framework / 'PrivateHeaders',
               framework / 'Headers', fakeroot / 'usr/include', fakeroot / 'usr/local/include']
    check(all(p.is_dir() for p in system), 'incomplete B33 headers')
    flags = [B31 / ('clang++' if cpp else 'clang'), '--target=arm64e-apple-ios27.0',
             '-mkernel', '-ffreestanding', '-mgeneral-regs-only', '-Oz', '-Wall', '-Wextra',
             '-Werror', '-Wno-unused-parameter', '-Wno-error=sign-compare',
             '-Wno-error=missing-designated-field-initializers', '-Wno-error=unused-but-set-global']
    if cpp:
        flags += ['-std=gnu++2b', '-fapple-kext', '-fno-rtti', '-fno-exceptions',
                  '-fsized-deallocation', STATIC, '-Wno-c99-designator', '-Wno-reorder-init-list',
                  '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier']
    else:
        flags += ['-std=gnu11']
    return flags + macros + ['-I' + str(out / k) for k in KITS if k != 'AdrenoMetal'] + [
        '-isystem' + str(p) for p in system]


def run(args, path, env, reject=None):
    result = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    path.write_bytes(result.stdout)
    if reject:
        check(result.returncode != 0 and reject in result.stdout, 'wrong-header negative control')
    else:
        check(not result.returncode, 'compile failed: ' + str(path))
    return result.stdout.count(b'warning:')


def controls(out, flags, env):
    """Demonstrate why neither matching imports nor matching .o hashes select A840."""
    src = out / 'Adreno740/NativeAdrenoPublish.cpp'
    selected = ['-include', out / 'adreno840/NativeAdrenoGpuContext.h']
    contract = ['-include', HERE / 'gpu_contract.hpp']
    run([*flags, *selected, *contract, '-fsyntax-only', src], out / 'contract.log', env)
    run([*flags, *contract, '-fsyntax-only', src], out / 'wrong-header.log', env,
        reject=b'A840 requires twelve buffers including AQE')
    control = out / 'wrong-header.o'
    run([*flags, '-c', src, '-o', control], out / 'unguarded.log', env)
    power = out / 'adreno840/IcelandGpuPower.cpp'
    # Reproduce offline/wsl_objects.py's older diagnostic flags as a negative control.
    old = out / 'old-recipe.o'
    run([*(a for a in flags if a != STATIC), '-c', power, '-o', old], out / 'old-recipe.log', env)
    before = examine(old.read_bytes())[0]
    after = examine((out / 'IcelandGpuPower.o').read_bytes())[0]
    extra = before['imports'] - after['imports']
    check(extra == {'___cxa_atexit', '___dso_handle', '_IOFreeData'} and
          before['imports'] >= after['imports'] and before['defs'] == after['defs'], 'destructor control')
    return dict(wrong_header_rejected=True, original_publish_identical=(
        control.read_bytes() == (out / 'NativeAdrenoPublish.o').read_bytes()),
        old_wsl_only_imports=sorted(extra))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sources', type=Path, required=True, help='local pinned UniXNU kit source directories')
    parser.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    parser.add_argument('--work', type=Path, default=WORK, help='parent of a new private staging directory')
    parser.add_argument('--cache', type=Path, help='optional private B31 object cache outside Git')
    args = parser.parse_args()
    pins, apple, macros, inputs = load(args.evidence)
    args.work.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='peripheral-compat-', dir=args.work.resolve()))
    print(out, flush=True)
    stage(out, args.sources.resolve(), pins)
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(out), 'HOME': str(out)}
    cache = None
    if args.cache:
        import sys
        sys.path.insert(0, str(HERE.parent))
        from build_replay.object_cache import ObjectCache
        cache = ObjectCache(args.cache, out, env, (B31 / 'clang', B31 / 'clang++'), CLANG_SHA, examine)
    report = dict(status='OBJECT_CONTRACT_ONLY', linked=False, device='HOLD',
                  kernel=KERNEL_SHA, static_destructors=STATIC, units={},
                  host_synthetic_touch=host(out, env))
    paths = sorted([*out.glob('*/*.cpp'), *out.glob('*/*.c')])
    check(len(paths) == len(set(p.stem for p in paths)) == 37, 'unit set')

    def build(src, dest=out):
        family = 'touch' if src.parent.name in ('QcomGeniSpi', 'touch') else 'adreno840'
        flags = arguments(out, macros[family], src.suffix == '.cpp')
        if src.stem == 'NativeAdrenoPublish':
            # Preserve the upstream A840 header selection, including for quoted includes.
            flags += ['-include', out / 'adreno840/NativeAdrenoGpuContext.h']
        obj = dest / (src.stem + '.o')
        if not cache:
            flags += ['-MMD', '-MF', obj.with_suffix('.d')]
        if dest != out:
            overlay = dest / 'source.json'
            header = 'NativeAdrenoScanoutSync.h'
            # Cached compilations run from the fresh stage so the overlay
            # can use stable relative paths. Keep the original recipe otherwise.
            base = Path('.') if cache else out
            overlay.write_text(json.dumps(dict(version=0, roots=[{
                'type': 'file', 'name': str(base / 'Adreno740' / header),
                'external-contents': str(base / dest.relative_to(out) / header)}])))
            flags += ['-ivfsoverlay', overlay]
        if cache:
            warnings = cache.build(flags, src, obj)
        else:
            warnings = run([*flags, '-c', src, '-o', obj], obj.with_suffix('.log'), env)
        data = obj.read_bytes()
        names, arrays = examine(data)
        metadata = dict(source_sha256=sha(src.read_bytes()), object_sha256=sha(data), warnings=warnings,
                        imports=sorted(names['imports']), exports=sorted(names['defs']),
                        weak_imports=sorted(names['weak_imports']), weak_defs=sorted(names['weak_defs']))
        return family, src, metadata, names, arrays

    records = {k: {} for k in ENTRY}
    with ThreadPoolExecutor(2) as pool:
        for family, src, metadata, names, arrays in pool.map(build, paths):
            report['units'][src.name] = metadata
            records[family][src.stem] = names
            if src.stem == 'NativeAdrenoGpuContext':
                report['gpu_tables'] = check_tables(arrays, inputs)
            if src.stem == ENTRY[family]:
                row = apple[family + '/' + src.name]
                check(row['source_sha256'] == metadata['source_sha256'], 'Apple source')
                compare(row, names)
                metadata['apple_equal_import_export_names'] = True
                metadata['apple_object_sha256'] = row['sha256']
    report['isolated_patch'] = trial(out, env, paths, records['adreno840'], build)
    if cache:
        report['object_cache'] = cache.results
        print('B31 cache hits', sum(t['state'] == 'hit' for t in cache.results.values()), 'of', len(cache.results))
    report['controls'] = controls(out, arguments(out, macros['adreno840'], True), env)
    report['package_pin_mismatches'] = sorted(name for name, item in inputs.items() if not item['same'])
    kernel = set(subprocess.check_output(['llvm-nm-22', '-gjU', KERNEL], text=True, env=env).splitlines())
    for family, entry in ENTRY.items():
        stats = dependencies(records[family], kernel, entry)
        report[family] = stats
        for level in ('entry', 'group'):
            row = stats[level]
            print(family, level, 'imports', row['total'], 'local', row['local_count'], 'M1', row['m1_count'],
                  'unmatched (strong / weak)', len(row['unmatched_strong']), len(row['unmatched_weak_only']))
    print(report['host_synthetic_touch'])
    print('Host and arm64e object checks only. No link, firmware, hardware or Metal qualification.')
    (out / 'result.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
