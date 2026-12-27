"""Negative controls on disposable generation outputs."""
import os
from pathlib import Path
import tempfile
import unittest

from build_replay import doconf as d


class Generation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / 'bsd'
        self.out.mkdir()
        self.makefile = self.out / 'Makefile'
        self.table = self.out / 'ioconf.c'
        for path in (self.makefile, self.table):
            path.write_bytes(b'former')
            os.utime(path, ns=(10**16, 10**16))

    def test_only_identical(self):
        def write():
            self.makefile.write_bytes(b'former')
            self.table.write_bytes(b'new')
        self.assertEqual(d.regenerate(self.out, write), ['Makefile'])
        self.assertEqual(self.makefile.stat().st_mtime_ns, 10**16)
        self.assertGreater(self.table.stat().st_mtime_ns, 10**16)
        self.assertEqual(self.table.read_bytes(), b'new')

    def test_flags_or_permissions_change(self):
        def write():
            self.makefile.write_bytes(b'new flags')
            self.table.chmod(0o700)
        self.assertEqual(d.regenerate(self.out, write), [])
        self.assertEqual(self.makefile.read_bytes(), b'new flags')

    def test_failure_and_redirection(self):
        def error():
            raise RuntimeError('generator exit')
        with self.assertRaisesRegex(RuntimeError, 'generator exit'):
            d.regenerate(self.out, error)
        self.makefile.unlink()
        self.makefile.symlink_to(self.table)
        with self.assertRaises(ValueError):
            d.regenerate(self.out, self.fail)

    def test_generated_lists(self):
        text = 'OBJS=a.o \\\n  b.cpo\n' + d.RULE + '\n'
        self.assertEqual(d.names(text), ['a.o', 'b.cpo'])
        for invalid in (text + text, text.replace('a.o', 'bad/x.o'), text.replace(d.RULE, '')):
            with self.assertRaises(ValueError):
                d.names(invalid)


if __name__ == '__main__':
    unittest.main()
