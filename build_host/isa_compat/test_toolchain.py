"""No cache, binary, Apple SDK or external tool required."""
import io
import struct
import unittest
from contextlib import redirect_stdout
from subprocess import CompletedProcess
from unittest.mock import patch

from . import toolchain as tc


def fixture(kind=1, subtype=0x80000002, count=1, tools=(), ntools=None):
    n = len(tools) if ntools is None else ntools
    command = struct.pack('<6I', 0x32, 24+8*len(tools), 1, 0x1b0300, 0x1b0300, n)
    command += b''.join(struct.pack('<II', *item) for item in tools)
    body = command*count
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, subtype, kind, count, len(body), 0, 0)+body


class Controls(unittest.TestCase):
    def test_usr00_filetype_and_ld_only(self):
        row = tc.build_version(fixture(kind=7, tools=[(3, 0x6a400000)]), 7)
        self.assertEqual(row, (1, 0x1b0300, 0x1b0300, [(3, 0x6a400000)]))
        self.assertEqual(tc.build_version(fixture(), 1)[3], [])
        for raw in (fixture(subtype=0xc0000002), fixture(subtype=2), fixture(kind=7)):
            with self.assertRaisesRegex(ValueError, 'user arm64e'):
                tc.build_version(raw, 1)

    def test_no_missing_truncated_or_duplicate_version(self):
        for raw in (b'', fixture()[:-1], fixture(count=0), fixture(count=2), fixture(ntools=3),
                    fixture(tools=[(3, 0x6a400000)], ntools=0)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                tc.build_version(raw, 1)

    def test_decode_exactly_one_instruction_per_offset(self):
        good = '  0: \tpacibsp\n   4:\tbraa\tx0, x1\n'
        keys = ['hint', 'branch']
        self.assertEqual(tc.decode(good, keys), 2)
        for text in (good.splitlines()[0], good.replace('4:', '0:'), good.replace('x1','x2'),
                     good.replace('pacibsp','hint #27'), good.replace('braa','<unknown>'),
                     good+'8: nop\n', "can't create arm64 llvm disassembler\n"):
            with self.subTest(row=text), self.assertRaisesRegex(ValueError, 'decoder coverage'):
                tc.decode(text, keys)

    def test_b32_zero_status_does_not_mean_success(self):
        data = ['arm64e\n', '0000000000000000 T _isa\n', 'MH_MAGIC_64 ARM64 E USR00 OBJECT\n',
                "sample.o:\n(__TEXT,__text) section\ncan't create arm64 llvm disassembler\n"]
        outputs = [CompletedProcess([], 0, text, '') for text in data]
        with patch.object(tc, 'run', side_effect=outputs):
            result = tc.b32_report(tc.Path('/offline'), tc.Path('sample.o'))
        self.assertEqual((result['otool_tvV_exit'], result['decoded']), (0, 0))
        outputs[-1] = CompletedProcess([], 0, '', '')
        with patch.object(tc, 'run', side_effect=outputs), self.assertRaisesRegex(ValueError, 'behavior'):
            tc.b32_report(tc.Path('/offline'), tc.Path('sample.o'))

    def test_fixed_public_sample_only(self):
        self.assertEqual(len(tc.PROBES), 20)
        self.assertEqual(len(tc.PROBES.keys()-tc.REJECT.keys()), 16)
        self.assertEqual(len(tc.PROBES.keys()-tc.IOS_REJECT.keys()), 13)
        with patch('sys.argv', ['toolchain','--source','ecv']), redirect_stdout(io.StringIO()) as out, \
             patch.object(tc, 'hosts', side_effect=AssertionError('host probe')):
            tc.main()
        self.assertEqual(out.getvalue(), '.text\n.globl _isa\n_isa:\nmrs x0, CNTVCTSS_EL0\n')
