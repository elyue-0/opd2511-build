"""Exercise the real Clang dependency scanner with disposable arm64e objects."""
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

from build_replay import object_cache as cache

CC = shutil.which('clang-22') or shutil.which('clang')


def validate(data):
    magic, cpu, subtype, kind = struct.unpack_from('<4I', data)
    if (magic, cpu, subtype & 0xffffff, kind) != (0xfeedfacf, 0x100000c, 2, 1):
        raise ValueError('arm64e MH_OBJECT')


def build(root, *, header='3', flags=(), inject=None, compiler=CC, cc_hash=None,
          overlay=False, shadow=False, locale='C'):
    stage = Path(tempfile.mkdtemp(dir=root))
    env = dict(HOME=str(stage), TMPDIR=str(stage), PATH='/usr/bin:/bin', LC_ALL=locale)
    (stage / 'sys').mkdir()
    (stage / 'sys/value.h').write_text('#define VALUE ' + header + '\n')
    (stage / 'api.h').write_text('#include <value.h>\n')
    (stage / 'force.h').write_text('#define EXTRA 2\n')
    if shadow:
        (stage / 'value.h').write_text('#define VALUE 4\n')
    src, obj = stage / 'probe.c', stage / 'probe.o'
    src.write_text('#include "api.h"\nint probe(void) { return VALUE + EXTRA; }\n')
    args = [compiler, '--target=arm64e-apple-ios27.0', '-mkernel', '-nostdinc',
            '-include', stage / 'force.h', '-isystem', stage / 'sys', '-I.', *flags]
    if overlay:
        (stage / 'alternate.h').write_text('#define VALUE 4\n')
        spec = stage / 'source.json'
        spec.write_text(json.dumps(dict(version=0, roots=[{
            'type': 'file', 'name': 'sys/value.h', 'external-contents': 'alternate.h'}])))
        args += ['-ivfsoverlay', spec]
    session = cache.ObjectCache(root / 'cache', stage, env, [compiler],
                                cc_hash or cache.file_digest(Path(compiler)), validate)
    if inject:
        inject(stage, session)
    session.build(args, src, obj)
    return session.results['probe.o'], obj.read_bytes(), (stage / 'probe.d').read_bytes()


class CacheTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def test_private(self):
        self.assertEqual(cache.private(self.root), self.root)
        link = self.root / 'foreign'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            cache.private(link)
        path = self.root / 'public'
        path.mkdir()
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            cache.private(path)

    def test_manifest(self):
        path = self.root / 'entry'
        data = cache.pack('k', {'x': 1}, b'binary', b'warning')
        cache.publish(path, data)
        self.assertEqual(cache.read(path, 'k', {'x': 1}), (b'binary', b'warning'))
        for key, inputs in [('other', {'x': 1}), ('k', {'x': 2})]:
            with self.assertRaises(ValueError):
                cache.read(path, key, inputs)
        for bad in (data[:-1], data + b'!', data.replace(b'binary', b'Binary')):
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                cache.read(path, 'k', {'x': 1})
        path.unlink()
        path.symlink_to(__file__)
        with self.assertRaises(ValueError):
            cache.read(path, 'k', {'x': 1})


@unittest.skipUnless(CC, 'requires Clang with an arm64e target')
class ClangTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def test_reuse_and_invalidation(self):
        first, data, deps = build(self.root)
        self.assertEqual(first['state'], 'compiled')
        self.assertIn(b'sys/value.h', deps)
        self.assertIn(b'force.h', deps)
        second, same, deps2 = build(self.root)
        self.assertEqual(second['state'], 'hit')
        self.assertEqual((first['key'], data, deps), (second['key'], same, deps2))
        for args in (dict(header='3 /* changed but emits identical instructions */'),
                     dict(flags=['-O1']), dict(locale='C.UTF-8'),
                     dict(inject=lambda p, _: (p / 'force.h').write_text('#define EXTRA 3\n'))):
            row, _, _ = build(self.root, **args)
            self.assertEqual(row['state'], 'compiled')
            self.assertNotEqual(row['key'], first['key'])
        hidden, changed, _ = build(self.root, shadow=True)
        redirect, actual, d = build(self.root, overlay=True)
        self.assertNotEqual(data, changed)
        self.assertIn(b'alternate.h', d)
        self.assertEqual(changed, actual)
        self.assertNotEqual(hidden['key'], redirect['key'])

    def test_corrupt_and_redirected(self):
        row, data, _ = build(self.root)
        path = self.root / 'cache' / (row['key'] + '.cache')
        path.write_bytes(path.read_bytes()[:-1])
        after, rebuilt, _ = build(self.root)
        self.assertEqual((after['state'], rebuilt), ('repaired', data))
        path.unlink()
        path.symlink_to(__file__)
        with self.assertRaisesRegex(ValueError, 'redirected'):
            build(self.root)
        self.assertTrue(path.is_symlink())

    def test_changed_compiler_and_env(self):
        with self.assertRaisesRegex(ValueError, 'compiler mismatch'):
            build(self.root, cc_hash='0' * 64)
        with self.assertRaisesRegex(ValueError, 'unexpected compiler environment'):
            build(self.root, inject=lambda p, s: s.env.update(CPATH=str(p)))
        program = self.root / 'test-compiler'
        program.write_text('never executed')
        with self.assertRaisesRegex(ValueError, 'compiler changed'):
            build(self.root, compiler=program, inject=lambda *_: program.write_text('modified'))

    def test_failure_never_publishes(self):
        for source in ('int v = ;', '#error no\n', 'char *p = __DATE__;\n'):
            with self.assertRaisesRegex(ValueError, 'failed'):
                build(self.root, inject=lambda p, _: (p / 'probe.c').write_text(source))
        self.assertFalse(list((self.root / 'cache').glob('*.cache')))

    def test_concurrent(self):
        with ProcessPoolExecutor(2) as pool:
            rows = list(pool.map(build, [self.root] * 4))
        self.assertEqual(sorted(r[0]['state'] for r in rows), ['compiled', 'hit', 'hit', 'hit'])
        self.assertEqual(len({r[0]['key'] for r in rows}), 1)
        self.assertEqual(len({r[1] for r in rows}), 1)
        self.assertEqual(len(list((self.root / 'cache').glob('*.cache'))), 1)


if __name__ == '__main__':
    unittest.main()
