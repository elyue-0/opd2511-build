"""Check the patch in a disposable source copy and require a strong provider."""
import subprocess
from inputs import HERE, check, pinned
from symbols import examine

NAME = '_native_adreno_scanout_writer'
PUBLISH = 'NativeAdrenoPublish'
CLIENT = 'NativeAdrenoUserClient'


def require_publisher(records):
    providers = {k for k, r in records.items() if NAME in r['defs'] - r['weak_defs']}
    check(providers == {PUBLISH}, 'no unique strong scanout writer')
    power = records['IcelandGpuPower']
    check('_native_adreno_publish' in power['imports'] - power['weak_imports']
          and '_native_adreno_publish' in records[PUBLISH]['defs'] - records[PUBLISH]['weak_defs'],
          'no strong publisher dependency')


def trial(out, env, paths, records, rebuild):
    header = 'NativeAdrenoScanoutSync.h'
    patch = pinned(HERE / 'scanout_writer.patch', 'f919aa28100d0d270d72828cc6e3f43f09d7b6453d7cfe476e7adaaa690fb853')
    alt = out / 'scanout'
    alt.mkdir()
    (alt / header).write_bytes((out / 'Adreno740' / header).read_bytes())
    subprocess.run(['git', 'apply', '-'], input=patch, env=env, cwd=alt, check=True)
    original = {k for k, r in records.items() if NAME in r['weak_defs']}
    check(original == {PUBLISH, CLIENT}, 'original weak pair')
    revised = dict(records)
    for src in paths:
        # Use the original compiler's transitive dependency files to include every
        # affected TU, even when the header is included indirectly.
        if header not in (out / (src.stem + '.d')).read_text():
            continue
        unit = src.stem
        check(unit in records, 'unexpected non-GPU scanout consumer')
        rebuild(src, alt)
        before = (out / (unit + '.o')).read_bytes()
        after = (alt / (unit + '.o')).read_bytes()
        desc = {}
        prior = examine(before, desc)[0]
        revised[unit] = examine(after)[0]
        if unit == PUBLISH:
            # Compare the entire object to the previous bytes except N_WEAK_DEF
            # in this named nlist_64 entry. Never write object bytes.
            pos = desc[NAME]
            check(before[pos] ^ after[pos] == 0x80 and before[:pos] == after[:pos]
                  and before[pos+1:] == after[pos+1:] and NAME in prior['weak_defs'],
                  'publisher changed beyond N_WEAK_DEF')
        else:
            check(before == after, 'unintended object change: ' + unit)
    check((alt / (CLIENT + '.o')).exists(), 'missing fallback recheck')
    require_publisher(revised)
    for bad in (records, {k: r for k, r in revised.items() if k != PUBLISH}):
        try:
            require_publisher(bad)
        except ValueError as exc:
            check(str(exc) == 'no unique strong scanout writer', 'unexpected rejection')
        else:
            raise ValueError('weak-only providers accepted')
    return dict(rebuilt=sorted(f.stem for f in alt.glob('*.o')), strong=PUBLISH, weak=CLIENT,
                original_pair_rejected=True, fallback_only_rejected=True, only_delta='N_WEAK_DEF')
