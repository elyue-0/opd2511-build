"""Offline WSL experiment on the exact XNU configuration fan-out. Never changes CI."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

from build_replay.catalog import (B33, JOBS, LOGGER, WORK, archive, digest, inventory,
                                  jsonsha, object_actions, regular)
from m1 import pseudo

CONFIG = '735f9adc33297fbce38fcabb762020793bdd57e18c585f2fcbc320b2cd52a948'
DOCONF = 'e56adddb1011213afd1328a782a5df517f1a42a2e9bc8aadd8ffa7220b3550e6'
XNU = '0edb47820a4ce547f32e4da09ef1244e91d196039da9d7abc83a3c7216abcc51'
PARTS = ('bsd', 'iokit', 'libkern', 'libsa', 'osfmk', 'pexpert', 'san', 'security')
RULE = '${OBJS}: $(firstword $(MAKEFILE_LIST))'
PROFILE = 'config.DEVELOPMENT_ARM64'


def regenerate(folder, generate):
    """In a disposable build directory, keep only byte-identical prior outputs.

    doconf runs to completion every time. No changed file receives a previous
    timestamp. In particular the first changed ioconf.c must be a fresh input.
    """
    retained = []
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        paths = [folder / 'Makefile', folder / 'ioconf.c']
        for p in paths:
            shutil.copy2(regular(p), Path(tmp) / p.name)
        generate()
        for p in paths:
            old = Path(tmp) / p.name
            if (stat.S_IMODE(regular(p).stat().st_mode) == stat.S_IMODE(old.stat().st_mode)
                    and p.read_bytes() == old.read_bytes()):
                os.replace(old, p)
                retained.append(p.name)
    return retained


def names(makefile):
    text = makefile.replace('\\\n', ' ')
    pseudo.need(text.count(RULE) == 1, 'unexpected generated Makefile dependency')
    rows = re.findall(r'^OBJS=(.*)$', text, re.M)
    pseudo.need(len(rows) == 1, 'unexpected OBJS definition')
    values = rows[0].split()
    pseudo.need(all(re.fullmatch(r'[\w.-]+\.(?:cpo|o)', name) for name in values), 'unexpected object name')
    return values


def table_action(source, folder, env, rebuild):
    # Project only the two real BSD table edges from the generated Makefile.
    # Never ask Linux make to run the full Darwin target.
    makefile = (folder / 'Makefile').read_text()
    pseudo.need(RULE in makefile and 'ioconf.o: ioconf.c\n' in makefile, 'missing BSD dependencies')
    args = ['clang-22', '--target=arm64e-apple-ios27.0', '-mkernel', '-ffreestanding',
            '-O2', '-DDRIVER_PRIVATE', '-I', str(source / 'bsd'), '-c', 'ioconf.c', '-o', 'ioconf.o']
    rule = ('ioconf.o: Makefile ioconf.c\n\t' + shlex.join(args) + '\n').encode()
    cmd = ['make', '-rR', '-s', '-f', '-', 'ioconf.o']
    probe = subprocess.run([*cmd, '-q'], input=rule, cwd=folder, env=env)
    pseudo.need(probe.returncode == int(rebuild), 'incorrect BSD table invalidation')
    if rebuild:
        subprocess.run(cmd, input=rule, cwd=folder, env=env, check=True)
    return digest(folder / 'ioconf.o')


def nm(path, option):
    result = subprocess.check_output(['llvm-nm-22', option, '-j', path], text=True,
                                     env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    return set(result.splitlines())


def experiment(out, evidence):
    xnu = WORK / 'check-devices/xnu'
    before = B33 / 'UniXNU/.cache/xnu-work/config'
    after = xnu / 'config'
    objroot = WORK / 'doconf-gcmexvSY'
    doconf = xnu / 'SETUP/config/doconf'
    pseudo.need(jsonsha(inventory(xnu)) == XNU, 'M1 source inventory')
    pseudo.need(digest(doconf) == DOCONF and digest(objroot / 'SETUP/config/config') == CONFIG,
                'WSL doconf tools')
    for master, expected in ((before, pseudo.BEFORE), (after, pseudo.AFTER)):
        pseudo.need(digest(master / 'MASTER') == expected and
                    digest(master / 'MASTER.arm64.bcm2837') == pseudo.SOC, 'master drift')
        pseudo.need(not (master / 'MASTER.arm64.bcm2837.iPhoneOS').exists(), 'unexpected profile override')
    with archive(evidence / f'link-{LOGGER}.zip', JOBS[LOGGER][1]) as z:
        apple = sorted(n for _, n in object_actions(z.read('m1-evidence/collection.log')))
    env = dict(PATH='/usr/bin:/bin', LC_ALL='C', HOME=str(out), TMPDIR=str(out),
               SRCROOT=str(xnu), OBJROOT=str(objroot))
    objects, groups = [], {}
    for part in PARTS:
        directory = out / part / 'DEVELOPMENT'
        directory.mkdir(parents=True)
        source = xnu / part / 'conf'

        def generate(master):
            command = [doconf, '-c', '-cpu', 'arm64', '-soc', 'bcm2837', '-platform', 'iPhoneOS',
                       '-d', directory, '-s', source, '-m', master, 'DEVELOPMENT']
            subprocess.run(command, env=dict(env, SOURCE=str(source) + '/'), cwd=out, check=True,
                           stdout=subprocess.PIPE)

        generate(before)
        makefile = directory / 'Makefile'
        baseline = makefile.stat().st_mtime_ns
        headers = {p.name: digest(p) for p in directory.glob('*.h')}
        prior = (directory / 'ioconf.c').read_text()
        old_config = (directory / PROFILE).read_text().splitlines()
        if part == 'bsd':
            old_sha = table_action(xnu, directory, env, rebuild=True)
            old_imports = nm(directory / 'ioconf.o', '-u')
        retained = regenerate(directory, lambda: generate(after))
        pseudo.need(retained == ['Makefile'] and makefile.stat().st_mtime_ns == baseline,
                    'unexpected changed Makefile or stale device table')
        pseudo.need(headers == {p.name: digest(p) for p in directory.glob('*.h')}, 'header drift')
        current = (directory / 'ioconf.c').read_text()
        pseudo.need(pseudo.initializers(current) == pseudo.expected(prior), 'wrong device set')
        new_config = (directory / PROFILE).read_text().splitlines()
        expected = [s for s in old_config if not (s.startswith('pseudo-device') and s.split()[-1] in pseudo.DEFER)]
        pseudo.need(new_config == expected and len(old_config) - len(expected) == 3, 'config drift')
        units = names(makefile.read_text())
        pseudo.need(('ioconf.o' in units) == (part == 'bsd'), 'wrong device table consumer')
        objects.extend(units)
        if part == 'bsd':
            new_sha = table_action(xnu, directory, env, rebuild=True)
            table = pseudo.audit(out, prior, nm)
            imports = nm(directory / 'ioconf.o', '-u')
            pseudo.need(old_imports == imports | {'_' + n for n in pseudo.DEFER} and
                        len(imports) == 11 and len(old_imports) == 14 and new_sha != old_sha,
                        'unexpected compiled initializer imports')
        repeat = regenerate(directory, lambda: generate(after))
        pseudo.need(repeat == ['Makefile', 'ioconf.c'], 'non-repeatable generator')
        if part == 'bsd':
            pseudo.need(table_action(xnu, directory, env, rebuild=False) == new_sha, 'stale repeated table')
        groups[part] = dict(objects=len(units), headers=len(headers), makefile_sha256=digest(makefile),
                            retained=retained, repeat_retained=repeat)
    pseudo.need(len(set(objects)) == 1086 and sorted(objects) == apple, 'Apple action set mismatch')
    return dict(scope='WSL doconf and isolated BSD table only', groups=groups,
                generated_objects=len(objects), apple_action_names_match=True, previous_object_sha256=old_sha,
                current=table, table_make_projection=['compile', 'recompile', 'up_to_date'],
                kernel_linked=False, apple_incremental_run=False, device='HOLD')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--work', type=Path, required=True, help='parent for a fresh private directory')
    cli.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    args = cli.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='doconf-', dir=args.work.resolve()))
    print(out, flush=True)
    report = experiment(out, args.evidence)
    (out / 'result.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
