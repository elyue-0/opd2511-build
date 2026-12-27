"""Portable negative tests. No Apple compiler, network, device or private credentials."""
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from build_replay.catalog import digest
from . import (ENFORCED, HERE, PINS, check_patch_list, diagnostics, policy_module, policy_step, providers, receipt,
               runner, target_actions)


class Boundaries(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_linux_never_fetches(self):
        with patch.object(sys, 'platform', 'linux'), self.assertRaisesRegex(ValueError, 'Intel Apple Runner'):
            runner.run()

    def test_cold_only(self):
        work = runner.reserve(self.root)
        marker = work / 'prior'
        marker.write_bytes(b'old')
        with self.assertRaises(FileExistsError):
            runner.reserve(self.root)
        self.assertEqual(marker.read_bytes(), b'old')
        alias = self.root/'alias'
        alias.symlink_to(work, target_is_directory=True)
        with self.assertRaises(ValueError):
            runner.reserve(alias)

    def test_policy_module_required(self):
        native = policy_module()
        self.assertEqual(native.AFTER, ENFORCED)
        self.assertEqual(native.OBJECT_ROOT, runner.OBJ)
        with patch('importlib.import_module', side_effect=ModuleNotFoundError('missing')):
            with self.assertRaises(ModuleNotFoundError):
                policy_module()

    def test_policy_not_optional(self):
        source = self.root / 'source'
        obj = self.root / 'obj'
        noop = SimpleNamespace(prepare=lambda *a, **kw: None, verify=lambda *a, **kw: None)
        with self.assertRaises(ValueError):
            policy_step(noop, source, obj, {}, upstream=self.root)
        with self.assertRaises(ValueError):
            policy_step(noop, source, obj, {'policy_restore': {'stage': 'SOURCE_PREPARED'}})
        obj.symlink_to(self.root / 'missing')
        with self.assertRaisesRegex(ValueError, 'cold tree'):
            policy_step(noop, source, obj, {}, upstream=self.root)

    def test_receipt_requires_every_object_and_flag(self):
        def incomplete(*args, report):
            report['policy_restore'].update(stage='OBJECTS_VERIFIED', source_sha256=ENFORCED,
                                            status='HOLD', object_manifest_sha256='1'*64, **bad)
            return report['policy_restore']

        for n, groups, flags in [(1085, 8, [1, 1, 1]), (1086, 7, [1, 1, 1]),
                                 (1086, 8, [1, 0, 0]), (1086, 8, [True]*3)]:
            bad = dict(groups=groups, objects=n, initial_values=flags)
            report = dict(policy_restore=dict(stage='SOURCE_PREPARED'))
            with self.assertRaisesRegex(ValueError, 'incomplete policy'):
                policy_step(SimpleNamespace(verify=incomplete), self.root, self.root, report)

    def test_reject_missing_patch_list(self):
        path = self.root / 'patch-list.txt'
        path.write_text('other')
        for value in ('', str(path)):
            with self.assertRaises(ValueError):
                check_patch_list(self.root, dict(UNIXNU_PATCH_LIST=value))

    def test_partial_provider_or_log(self):
        bad = dict(providers={}, pins=dict.fromkeys(PINS))
        with self.assertRaisesRegex(ValueError, 'incomplete provider'):
            providers.verify(self.root, bad)
        with self.assertRaisesRegex(ValueError, 'cold compile'):
            target_actions(b'CC main.o\n', [f'{n}.o' for n in range(1086)])

    def test_recipe_scoping_even_after_failure(self):
        prefix = str(self.root / 'iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk')
        absent = prefix + '/usr/local/include/iBoot'
        other = prefix + '/PrivateHeaders/AppleFeatures'
        present = self.root / 'iPhoneOS.platform/Developer/SDKs/sibling/PrivateHeaders/AppleFeatures'
        present.mkdir(parents=True)
        keep = ['clang', '-Werror', '-isystem', str(present), '-I/other/usr/local/include/iBoot']
        path = self.root / 'recipe'
        before = (json.dumps(dict(arguments=keep + ['-I', absent, '-I'+other])) + ',\n').encode()
        path.write_bytes(before)
        with self.assertRaisesRegex(RuntimeError, 'abort'):
            with providers.driver_recipe(path) as row:
                self.assertEqual(row['absent_sdk_includes'], ['-I', absent, '-I'+other])
                self.assertEqual(json.loads(path.read_bytes())['arguments'], keep)
                raise RuntimeError('abort')
        self.assertEqual(path.read_bytes(), before)

    def test_no_raw_or_failed_output(self):
        p = self.root / 'collection.der'
        p.write_bytes(b'\xcf\xfa\xed\xfe' + bytes(1024))
        with self.assertRaisesRegex(ValueError, 'CMS profile'):
            receipt.check_envelope(p, digest(p), dict(sha256='2'*64, bytes=120))
        out = self.root / 'publish'
        with self.assertRaises(ValueError):
            receipt.stage(self.root, out, dict(policy_restore=dict(stage='HOLD')), '1'*40)
        self.assertFalse(out.exists())

    def test_public_failure_report_redaction(self):
        uni = self.root/'build/unixnu'
        file = uni/'.cache/xnu-work/bsd/kern/kern_cs.c'
        file.parent.mkdir(parents=True)
        file.write_text('')
        log = self.root/'build/bootstrap.log'
        log.write_text(f'{file}:111:8: error: static assertion failed CANARY\n'
                       '/private/CANARY.c:33:4: fatal error: CANARY file not found\n'
                       ' "_armcpu_smp_step", referenced from:\n'
                       ' "_CANARY", referenced from:\n'
                       'ENV=CANARY\n')
        item = diagnostics.failure(self.root, 'cold bootstrap', ValueError('CANARY'))
        self.assertEqual(item['error_count'], 2)
        self.assertEqual(item['unresolved_count'], 2)
        self.assertEqual(item['known_unresolved'], ['_armcpu_smp_step'])
        self.assertEqual(item['coordinates'], [dict(file='.cache/xnu-work/bsd/kern/kern_cs.c',
                                                   line=111, column=8, category='STATIC_ASSERT')])
        public = json.dumps(item)
        self.assertNotIn('CANARY', public)
        self.assertNotIn(str(self.root), public)

    def test_parent_and_child_output_captured(self):
        path = self.root / 'native.log'
        code = ("from build_replay.enforced.diagnostics import private_output\n"
                "import subprocess,sys,pathlib\n"
                "with private_output(pathlib.Path(sys.argv[1])):\n"
                " print('PARENT')\n"
                " subprocess.run([sys.executable,'-c','import sys; print(123,file=sys.stderr)'],check=True)\n"
                "print('PUBLIC')\n")
        p = subprocess.run([sys.executable, '-B', '-c', code, path], capture_output=True, check=True)
        self.assertEqual((p.stdout, p.stderr), (b'PUBLIC\n', b''))
        self.assertCountEqual(path.read_text().splitlines(), ['PARENT', '123'])

    def test_workflow_boundary(self):
        body = (HERE.parents[1] / '.github/workflows/opd2511-enforced.yml').read_text()
        self.assertIn('    paths: [.github/workflows/opd2511-enforced.yml]\n', body)
        self.assertIn("    branches: [codex/opd2511-m1]\n", body)
        self.assertIn("  contents: read\n", body)
        build = 'python3 -Bu -m build_replay.enforced --apple-build'
        self.assertEqual([line.strip() for line in body.splitlines() if build in line],
                         [build+' --cold-stacks --platform-inputs', build])
        self.assertNotRegex(body, r'actions/cache|restore-keys|secrets\.|continue-on-error|\.pem|\.log')
        self.assertEqual(body.count('uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f'), 3)
        self.assertEqual(body.count("if: success() && steps.links.outcome == 'success'"), 2)
        self.assertEqual(body.count('retention-days: 7'), 3)
        self.assertEqual(body.count('if-no-files-found: error'), 3)
        files = re.findall(r'runner\.temp \}\}/opd2511-enforced/([^\s]+)', body)
        self.assertCountEqual(files, ['summary.json', 'success/m1-evidence/result.json',
                                      'success/m1-evidence/result.json', 'success/m1-evidence/collection.der',
                                      'success/m1-evidence/standalone.der',
                                      'success/prelink-input/collection.noctf.der'])
        runs = re.findall(r'^        run: \|\n((?:          .*\n)+)', body, re.M)
        self.assertEqual(len(runs), 2)
        for script in runs:
            subprocess.run(['/bin/bash', '-n'], input=script, text=True, check=True)


if __name__ == '__main__':
    unittest.main()
