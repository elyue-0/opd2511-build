"""Portable plan and parser tests. Synthetic bytes provide no Apple build evidence."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import (BOUNDARY, LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_LOAD_DYLIB, LC_MAIN,
               MH_EXECUTE, MH_OBJECT, SOURCE, TARGETS, XCRUN, imports, inspect, invoke,
               main, source, steps)


def dependency(name):
    path = f'/System/Library/Frameworks/{name}.framework/Versions/A/{name}'.encode() + b'\0'
    path += bytes(-len(path) % 8)
    return struct.pack('<6I', LC_LOAD_DYLIB, 24 + len(path), 24, 0, 0, 0) + path


def fixture(arch, kind, *, extras=(), framework='Virtualization', minimum=13, osid=1, main_offset=512):
    commands = [struct.pack('<6I', LC_BUILD_VERSION, 24, osid, minimum << 16, 26 << 16, 0)]
    if kind == MH_EXECUTE:
        commands.extend([dependency('Foundation'), dependency(framework),
                         struct.pack('<IIQQ', LC_MAIN, 24, main_offset, 0)])
    commands.extend(extras)
    body = b''.join(commands)
    return (struct.pack('<8I', 0xfeedfacf, *TARGETS[arch], kind, len(commands), len(body), 0, 0)
            + body + bytes(600))


class ProbePlan(unittest.TestCase):
    def cli(self, *args):
        with patch('sys.argv', ['vz_compile', *args]), redirect_stdout(StringIO()) as out:
            rc = main()
        record = json.loads(out.getvalue())
        self.assertEqual({k: record[k] for k in BOUNDARY}, BOUNDARY)
        return rc, record

    def test_plan_cannot_start_compiler(self):
        with patch('subprocess.run', side_effect=AssertionError):
            rc, record = self.cli()
        self.assertEqual((rc, record['status']), (0, 'PLAN_ONLY'))
        self.assertEqual(set(record['commands']), {'arm64', 'x86_64'})

    def test_no_apple_tools_on_linux(self):
        with patch('sys.platform', 'linux'), patch('subprocess.run', side_effect=AssertionError):
            rc, record = self.cli('--apple-build')
        self.assertEqual((rc, record['phase'], record['status']), (1, 'preflight', 'HOLD'))

    def test_second_target_failure_clears_partial_build(self):
        # Synthetic files exercise failure handling only. No command is executed.
        calls, directories = [], []

        def tool(argv, *, cwd, env, **unused):
            self.assertEqual(tuple(argv[:3]), XCRUN)
            self.assertNotIn('OPD_VZ_MANIFEST', env)
            tool, args = argv[3], argv[4:]
            calls.append(tool)
            directories.append(cwd)
            out, rc = '', 0
            if tool.startswith('--show-sdk-'):
                out = str(cwd) if tool == '--show-sdk-path' else '26.5'
            elif tool == 'swiftc' and args == ['--version']:
                out = 'Apple Swift version (unit test)'
            elif tool == 'swiftc':
                if cwd.name == 'x86_64':
                    rc = 2
                else:
                    kind = MH_OBJECT if '-emit-object' in args else MH_EXECUTE
                    (cwd / args[-1]).write_bytes(fixture(cwd.name, kind))
            elif tool == 'lipo':
                out = cwd.name
            elif tool == 'nm':
                out = '_OBJC_CLASS_$_VZVirtualMachine\\n_OBJC_CLASS_$_VZMacOSRestoreImage'
            else:
                self.fail(tool)
            return subprocess.CompletedProcess(argv, rc, out.encode(), b'')

        with patch('sys.platform', 'darwin'), patch('platform.machine', return_value='x86_64'), \
                patch('os.geteuid', return_value=501), patch.dict('os.environ', DEVELOPER_DIR='/'), \
                patch(__package__ + '.source', return_value=b''), patch('subprocess.run', side_effect=tool):
            rc, record = self.cli('--apple-build')
        self.assertEqual((rc, record['status'], record['phase']), (1, 'HOLD', 'x86_64/compile'))
        self.assertEqual(calls[-6:], ['swiftc', 'lipo', 'nm', 'swiftc', 'lipo', 'swiftc'])
        self.assertFalse(any(path.exists() for path in directories))

    def test_fixed_arguments(self):
        sdk = '/SDK path/MacOSX.sdk'
        for arch in TARGETS:
            recipe = steps(arch, sdk)
            self.assertEqual([args[3] for args in recipe.values()], ['swiftc', 'lipo', 'nm', 'swiftc', 'lipo'])
            for argv in recipe.values():
                self.assertEqual(tuple(argv[:3]), XCRUN)
                self.assertNotIn('--ipsw', argv)
            compile_args, link = recipe['compile'], recipe['link']
            for argv in (compile_args, link):
                self.assertEqual(argv[4:8], ['-target', arch + '-apple-macosx13.0', '-sdk', sdk])
            self.assertIn('-parse-as-library', compile_args)
            self.assertIn('-emit-object', compile_args)
            self.assertEqual(compile_args[compile_args.index('-swift-version')+1], '5')
            self.assertEqual(link[-4:], ['-Xlinker', '-no_adhoc_codesign', '-o', 'Probe.link'])
            self.assertEqual(link[8:14], ['-emit-executable', 'Probe.o', '-framework', 'Foundation',
                                         '-framework', 'Virtualization'])
        with self.assertRaises(ValueError):
            steps('arm64e', sdk)

    def test_bad_or_redirected_source(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            probe = root / SOURCE
            probe.parent.mkdir(parents=True)
            probe.write_bytes(bytes(5389))
            with self.assertRaisesRegex(ValueError, 'probe changed'):
                source(root)
            probe.rename(root / 'copy')
            probe.symlink_to(root / 'copy')
            with self.assertRaisesRegex(ValueError, 'probe path'):
                source(root)

    def test_source_location_only(self):
        record = dict(phase='arm64/compile', diagnostics=[])
        child = subprocess.CompletedProcess([], 1, b'PRIVATE',
                                           b'/PRIVATE/Probe.swift:42:10: error: PRIVATE\n')
        with patch('subprocess.run', return_value=child), self.assertRaisesRegex(ValueError, 'tool failed'):
            invoke(['unused'], '.', {}, record)
        self.assertEqual(record['diagnostics'][0]['coordinates'], [[42, 10, 'error']])
        self.assertNotIn('PRIVATE', json.dumps(record))


class StaticInspection(unittest.TestCase):
    def test_unsigned_thin_targets(self):
        for arch in TARGETS:
            for kind in (MH_OBJECT, MH_EXECUTE):
                report = inspect(fixture(arch, kind), arch, kind)
                self.assertFalse(report['code_signature'])
                self.assertEqual(report['arch'], arch)
                self.assertEqual(report['frameworks'], [] if kind == MH_OBJECT else ['Foundation', 'Virtualization'])

    def test_signature_framework_and_entry(self):
        signature = struct.pack('<4I', LC_CODE_SIGNATURE, 16, 600, 20)
        for options in (dict(extras=[signature]), dict(framework='Other'), dict(main_offset=0),
                        dict(main_offset=1 << 30), dict(minimum=12), dict(osid=2)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                inspect(fixture('arm64', MH_EXECUTE, **options), 'arm64', MH_EXECUTE)

    def test_truncated_fat_wrong_target_and_command(self):
        raw = fixture('arm64', MH_OBJECT)
        signed = struct.pack('<4I', LC_CODE_SIGNATURE, 16, 600, 20)
        for bad in (raw[:31], raw[:51], b'\xca\xfe\xba\xbe' + raw[4:],
                    raw[:8] + struct.pack('<I', 2) + raw[12:], fixture('x86_64', MH_OBJECT),
                    fixture('arm64', MH_EXECUTE), fixture('arm64', MH_OBJECT, extras=[signed]),
                    fixture('arm64', MH_OBJECT, extras=[bytes(8)]),
                    fixture('arm64', MH_OBJECT, extras=[raw[32:56]])):
            with self.assertRaises(ValueError):
                inspect(bad, 'arm64', MH_OBJECT)

    def test_imports_require_both_branches(self):
        intel = '_OBJC_CLASS_$_VZVirtualMachine'
        arm = intel + '\n_OBJC_CLASS_$_VZMacOSRestoreImage'
        self.assertTrue(imports(arm, 'arm64'))
        self.assertFalse(imports(intel, 'x86_64'))
        for text, arch in ((arm, 'x86_64'), (intel, 'arm64'), ('', 'x86_64')):
            with self.assertRaises(ValueError):
                imports(text, arch)


if __name__ == '__main__':
    unittest.main()
