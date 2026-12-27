"""Bounded recovery export and section checks. No guest or loader execution."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest

from . import dyld_targets as t
from .dyld_symbols import Export, RESOLVER, REEXPORT, VARIANT

PARTS = [t.Section('data', 0x10, 0x30, False, False), t.Section('bss', 0x30, 0x40, True, False),
         t.Section('text', 0x50, 0x62, False, True)]


class Ranges(unittest.TestCase):
    def test_adjustment(self):
        for value, adjustment in ((16, 16), (47, -31), (48, 15)):
            self.assertEqual(t.target(PARTS, Export(0, value=value), adjustment)[0].zero, value == 48)
        for value, adjustment in ((16, -1), (32, 16), (47, 1), (48, -1)):
            with self.assertRaises(ValueError):
                t.target(PARTS, Export(0, value=value), adjustment)

    def test_resolver_is_separate(self):
        probe = Export(RESOLVER, value=80, auxiliary=92)
        self.assertEqual(t.target(PARTS, probe, 0), (PARTS[2], PARTS[2]))
        for v in (None, 17, 49, 67, 81, 96, 98):
            with self.assertRaises(ValueError):
                t.target(PARTS, probe._replace(auxiliary=v), 0)
        with self.assertRaises(ValueError):
            t.target(PARTS, probe, 4)
        with self.assertRaises(ValueError):
            t.target(PARTS, Export(VARIANT, value=80, auxiliary=1), 0)

    def test_ambiguous_or_unmapped(self):
        for parts, value in (([], 8), (PARTS*2, 17), (PARTS, 64), (PARTS, 79), (PARTS, 0)):
            with self.assertRaisesRegex(ValueError, 'target section'):
                t.section(parts, value)

    def test_alias_and_provider(self):
        a = SimpleNamespace(paths=[('load', 'b')], exports={b'x':Export(REEXPORT, 1, b'y')})
        b = SimpleNamespace(paths=[('reexport', 'c')], exports={})
        c = SimpleNamespace(exports={b'y':Export(0, value=16)})
        libs = {'a':a, 'b':b, 'c':c}
        self.assertEqual(t.endpoint(libs, ['a','b','c'], b'x', 0), (b'y', c.exports[b'y'], 1, 1))
        with self.assertRaisesRegex(ValueError, 'explicit'):
            t.endpoint(libs, ['a', 'c'], b'x', 0)
        with self.assertRaisesRegex(ValueError, 'implicit'):
            t.endpoint(libs, ['b', 'a'], b'x', 0)
        with self.assertRaisesRegex(ValueError, 'terminal'):
            t.endpoint(libs, ['c'], b'y', RESOLVER)

    def test_require_no_inline_addend(self):
        def probe(word):
            t.check_slots(None, None, None, {0:('data', word, object())})
        probe(1 << 62)
        probe((3 << 62) | (1 << 40))
        for i in (32, 40, 50):
            with self.assertRaisesRegex(ValueError, 'inline'):
                probe((1 << 62) | (1 << i))

    def test_export_reference(self):
        data = b'-:\n\nExports trie:\n0x00000050  _x [resolver=0x0000005C]\n0x00000028  _d\n'
        exp = {b'_x':Export(RESOLVER, value=80, auxiliary=92), b'_d':Export(0, value=40)}
        self.assertEqual(t.compare(data, exp), 2)
        for change in (b'_x', b'0000005C', b'00000050', b'_d', b'00000028', b'Exports trie:'):
            with self.assertRaises(ValueError):
                t.compare(data.replace(change, b'other'), exp)

    def test_section_bounds(self):
        # Only command envelopes are needed here. No executable bytes.
        blob = bytearray(256)
        struct.pack_into('<II', blob, 16, 1, 152)
        struct.pack_into('<II16s4Q4I', blob, 32, 25, 152, b'__TEXT', 0, 256, 0, 256, 5, 5, 1, 0)
        struct.pack_into('<16s16sQQ5I', blob, 104, b'__text', b'__TEXT', 192, 4, 192, 2, 0, 0, 0x80000000)
        self.assertEqual(t.sections(blob), [t.Section('__TEXT,__text',192,196,False,True)])
        for off, n in ((16, 2), (36, 64), (88, 1), (96, 2), (136, 253), (152, 196), (168, 1)):
            changed = bytearray(blob)
            struct.pack_into('<I', changed, off, n)
            with self.subTest(off=off), self.assertRaises(ValueError):
                t.sections(changed)


@unittest.skipUnless(os.getenv('OPD_DESKTOP_MEDIA'), 'requires the exact recovery inputs')
class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools = os.getenv('OPD_DYLD_TOOLS') == '1'
        cls.r = t.review(Path(os.environ['OPD_DESKTOP_MEDIA']), tools=cls.tools)

    def test_records(self):
        self.assertEqual(self.r['target_records_sha256'],
                         '5fe592a4168b0bb8e08596b9805a747f9a82950b7a9158186595c65a3fa235cf')
        self.assertEqual(sum(item['slots'] for item in self.r['addends']), 150)
        self.assertEqual([self.r['launchd_rows'][k] for k in ('measured','instructions','file_data','zero_fill')],
                         [654,575,72,7])
        self.assertEqual(self.r['bind_slots']['measured'], 12540)
        self.assertEqual(self.r['rows']['outside_optional'], 19)
        self.assertTrue(all(v is None for v in self.r['runtime'].values()))
        self.assertEqual(self.r['pid1'], 'HOLD')

    def test_llvm(self):
        if self.tools:
            self.assertEqual(self.r['reference'], dict(direct_exports=30405, dylibs=55))
            self.assertEqual(sha256((json.dumps(self.r, sort_keys=True, indent=2)+'\n').encode()).hexdigest(),
                             '19cd2e227c780ce464b1f204393738935e44e59c6c8c4edacc8a40ea5ba7ca6f')
        else:
            self.assertIsNone(self.r['reference'])
