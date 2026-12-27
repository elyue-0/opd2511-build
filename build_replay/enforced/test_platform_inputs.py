"""Historical builds, provenance failures and a real disposable 6,129-file tree."""
from copy import deepcopy
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from build_replay.intake import checks, delayed, frozen
from policy_restore import native, test_native
from . import platform_inputs as board, stacks


class Selection(unittest.TestCase):
    def test_profiles(self):
        for pair in ((False, False), (True, False), (True, True)):
            board.select(*pair)
        for pair in ((False, True), (True, 1), ('cold', True)):
            with self.assertRaisesRegex(ValueError, 'require cold stacks'):
                board.select(*pair)

    def test_delayed_receipt_is_not_platform(self):
        original = frozen.pinned(delayed.RECEIPTS/'result.json', delayed.REPORT)
        opts = dict(cold_stacks=True, platform_inputs=True)
        checks(original, delayed.REV, cold_stacks=True)
        with self.assertRaisesRegex(ValueError, 'wrong platform profile'):
            checks(original, delayed.REV, **opts)
        enriched = dict(original, platform_inputs=deepcopy(board.PROFILE))
        with self.assertRaisesRegex(ValueError, 'wrong platform profile'):
            checks(enriched, delayed.REV, cold_stacks=True)
        with self.assertRaisesRegex(ValueError, 'unverified policy derivation'):
            checks(enriched, delayed.REV, **opts)
        for field in board.PROFILE:
            bad = deepcopy(enriched)
            bad['platform_inputs'][field] = 'changed'
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'platform source receipt'):
                checks(bad, delayed.REV, **opts)


class Sources(unittest.TestCase):
    def test_disposable_tree(self):
        with TemporaryDirectory() as folder:
            rd = Path(folder).resolve()
            source, upstream, obj = test_native.fixture(rd)
            uni, report = rd/'unixnu', {}
            orig = native.prepare(source, upstream, obj, report=report)
            stacks.prepare(native, uni, report)
            obj.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'workspace reused'):
                board.prepare(native, uni, report)
            obj.rmdir()
            target = source/next(iter(board.BEFORE))
            alias = rd/'shared'
            os.link(target, alias)
            with self.assertRaisesRegex(ValueError, 'shared platform source'):
                board.prepare(native, uni, report)
            alias.unlink()
            board.prepare(native, uni, report)
            self.assertEqual(report['policy_restore'], orig)
            self.assertEqual(report['platform_inputs'], board.PROFILE)
            self.assertEqual(native.canonical(native.d.inventory(source)), board.TREE)
            with self.assertRaisesRegex(ValueError, 'workspace reused'):
                board.prepare(native, uni, report)
            with self.assertRaisesRegex(ValueError, 'wrong platform profile'):
                stacks.verify(native, uni, dict(report))
            with self.assertRaises(FileNotFoundError) as exc:
                stacks.verify(native, uni, dict(report), platform_inputs=True)
            self.assertTrue(Path(exc.exception.filename).is_relative_to(uni/'build'))

            def refuse(msg, row):
                with self.assertRaisesRegex(ValueError, msg):
                    stacks.verify(native, uni, row, platform_inputs=True)
                self.assertEqual(row['policy_restore'], dict(stage='HOLD', status='HOLD'))

            for key in board.PROFILE:
                bad = deepcopy(report)
                bad['platform_inputs'][key] = ''
                refuse('platform source provenance', bad)
            marker = rd/'platform-inputs-v1.json'
            stamp = marker.stat().st_mtime_ns
            stale = rd/'pe_identify_machine.o'
            stale.write_bytes(bytes(64))
            os.utime(stale, ns=(1, 1))
            with self.assertRaisesRegex(ValueError, 'unclean object'):
                native._objects(rd, [stale.name], stamp)
            os.utime(marker, ns=(1, 1))
            refuse('platform source provenance', dict(report))
            os.utime(marker, ns=(stamp, stamp))
            os.link(target, alias)
            refuse('unexpected platform source changes', dict(report))
            alias.unlink()
            target.write_bytes(target.read_bytes() + b'\n')
            os.utime(target, ns=(stamp, stamp))
            refuse('native source inventory', dict(report))
            marker.write_bytes(b'{}')
            refuse('platform source provenance', dict(report))


if __name__ == '__main__':
    unittest.main()
