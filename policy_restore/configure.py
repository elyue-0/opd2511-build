"""Regenerate every DEVELOPMENT_ARM64 group with the pinned project tools."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shlex
import subprocess

from .derive import LAB, LOCK, ROOT, UPSTREAM, canonical, checked, digest, need

CONFIG = '735f9adc33297fbce38fcabb762020793bdd57e18c585f2fcbc320b2cd52a948'
DOCONF = 'e56adddb1011213afd1328a782a5df517f1a42a2e9bc8aadd8ffa7220b3550e6'
PREVIOUS = 'e8b57f4b780052bf5315c085968369ced45acf59b500a2b96425eb51acd6054f'
IOCONF = '4c62e80f6c4b4c0fbdb304411e8469dfa8187ed3f142c68fe308b618d5d52471'
PROFILE = 'config.DEVELOPMENT_ARM64'
PARTS = ('bsd', 'iokit', 'libkern', 'libsa', 'osfmk', 'pexpert', 'san', 'security')
MANDATORY = ('CONFIG_ENFORCE_SIGNED_CODE', 'CONFIG_ENFORCE_LIBRARY_VALIDATION')
REFERENCE = '57b4b0a0036d3f96467164ff1210e2f618df3f6d111e160ae191cef95b18d00c'
SCRIPT = '22330b49e5c9e5d36f22a5779bc5a19ec177b2796fba56d373863b43e409765e'


def environment(work):
    return dict(PATH='/usr/bin:/bin', LC_ALL='C', HOME=str(work), TMPDIR=str(work),
                SRCROOT=str(work / 'xnu'), OBJROOT=str(work / 'obj'))


def settings():
    cfg = json.loads(checked(LAB / 'kernel/52076903323/result.json', REFERENCE))['config']
    script = checked(UPSTREAM / 'scripts/build-xnu-4k-baseline.sh', SCRIPT)
    need(cfg['XNU_ARM64_16K_PAGES'] == '0' and cfg['XNU_NATIVE_CS_HASH_CACHE'] == '1' and
         cfg['UNIXNU_XNU_TARGET'] == 'macosx' and
         b'ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE' in script,
         'frozen 4 KiB recipe')
    # These settings supplement doconf. They are deliberately scoped to the check.
    return {'target': 'XNU_TARGET_OS_OSX=1', 'bsd/kern/ubc_subr.c': 'XNU_NATIVE_CS_HASH_CACHE=1'}


def headers(work):
    """Keep the separately pinned public TrustCache headers outside the source inventory."""
    repo = ROOT.parent / 'b33-xnu-work/source-cache/xnu-trustcache'
    commit = json.loads(checked(ROOT / 'b35/locks.json', LOCK))['pins']['trustcache']['commit']
    where = 'EXTERNAL_HEADERS/TrustCache'
    destination = work / 'verified_headers/TrustCache'
    destination.mkdir(parents=True)
    names = ('API.h', 'RawTypes.h', 'Return.h', 'Types.h', 'TypesConfig.h')
    pins = {}
    for name in names:
        data = subprocess.check_output(['/usr/bin/git', '--no-replace-objects', 'cat-file', 'blob',
                                        f'{commit}:{where}/{name}'], env=environment(work), cwd=repo, timeout=10)
        need(data == checked(repo / where / name), 'public TrustCache header drift')
        (destination / name).write_bytes(data)
        pins[name] = digest(data)
    return dict(commit=commit, public_headers=pins)


def profile(text):
    lines = [' '.join(row.split()) for row in text.splitlines()
             if not row.startswith(('objectdir', 'sourcedir'))]
    additions = ['options ' + key for key in MANDATORY]
    need(all(lines.count(option) == 1 for option in [*additions, 'options CONFIG_MACF']),
         'mandatory configuration absent or duplicated')
    need(digest('\n'.join(s for s in lines if s not in additions).encode()) == PREVIOUS,
         'independent configuration drift')
    return digest('\n'.join(lines).encode())


def flags(folder):
    text = (folder / 'Makefile').read_text().replace('\\\n', ' ')
    defines, = re.findall('^export CONFIG_DEFINES = (.*)$', text, re.M)
    defs = shlex.split(defines)
    need(all(s.startswith('-D') for s in defs), 'unrecognized config flags')
    for name in MANDATORY:
        need([x for x in defs if x.split('=')[0] == '-D' + name] == ['-D' + name],
             'mandatory compiler define drift')
    meta = (folder / 'meta_features.h').read_text()
    via_header = folder.parent.name in ('bsd', 'security')
    if via_header:
        need(meta.count('#include <config_macf.h>') == 1 and
             (folder / 'config_macf.h').read_text().strip() == '#define CONFIG_MACF 1', 'MACF header')
    need([x for x in defs if x.split('=')[0] == '-DCONFIG_MACF'] ==
         ([] if via_header else ['-DCONFIG_MACF']), 'MACF configuration mismatch')
    feature, = re.findall(r'^CFLAGS\s*\+= .*?-include meta_features.h(.*)$', text, re.M)
    return [*defs, '-include', 'meta_features.h', *[s for s in feature.split() if s.startswith('-D')]]


def part(work, name):
    root = work / 'xnu'
    src = root / name / 'conf'
    dst = work / 'obj' / name / 'DEVELOPMENT'
    dst.mkdir(parents=True)
    args = [root / 'SETUP/config/doconf', '-c', '-cpu', 'arm64', '-soc', 'bcm2837',
            '-platform', 'iPhoneOS', '-d', dst, '-s', src, '-m', root / 'config', 'DEVELOPMENT']
    subprocess.run(args, cwd=dst, env=dict(environment(work), SOURCE=str(src) + '/'),
                   timeout=45, check=True, capture_output=True)
    return generated(dst, name)


def generated(dst, name):
    normalized = profile((dst / PROFILE).read_text())
    checked(dst / 'ioconf.c', IOCONF)
    line, = re.findall('^OBJS=(.*)$', (dst / 'Makefile').read_text().replace('\\\n', ' '), re.M)
    names = line.split()
    need(all(re.fullmatch(r'[\w.-]+\.(?:o|cpo)', unit) for unit in names) and
         ('ioconf.o' in names) == (name == 'bsd'), 'unexpected object inventory')
    definitions = flags(dst)
    return names, dict(objects=len(names), profile=normalized, definitions=canonical(definitions),
                       macf='config_macf.h' if (dst / 'config_macf.h').exists() else 'compiler')


def configure(work):
    checked(work / 'xnu/SETUP/config/doconf', DOCONF)
    tool = work / 'obj/SETUP/config/config'
    tool.parent.mkdir(parents=True)
    tool.write_bytes(checked(LAB / 'doconf-gcmexvSY/SETUP/config/config', CONFIG))
    tool.chmod(0o700)
    with ThreadPoolExecutor(max_workers=2) as pool:
        groups = dict(zip(PARTS, pool.map(lambda name: part(work, name), PARTS), strict=True))
    all_objects = [obj for names, _ in groups.values() for obj in names]
    need(len(all_objects) == len(set(all_objects)) == 1086, 'unexpected object count')
    return dict(groups={key: report for key, (_, report) in groups.items()},
                all_objects=canonical(sorted(all_objects)), invalidate_prior_actions=len(all_objects),
                settings=settings(), device_table=IOCONF, headers=headers(work))
