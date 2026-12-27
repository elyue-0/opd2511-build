"""Negative controls on detached copies of the original LC metadata only."""
import struct
import unittest

from root_path.volume import IMAGE, INIT, open_tree
from .dyld_layout import identify, metadata, segments


@unittest.skipUnless(IMAGE.is_file(), "original recovery APFS file unavailable")
class Layout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open_tree() as (tree, _):
            original = tree.read(INIT, tree.find(INIT), binary=True)
            identify(original, INIT)
            _, blob, cls.start, cls.limit, cls.tables = metadata(original, INIT)
            cls.data = bytes(blob[:cls.limit])
        offsets = struct.unpack_from(f"<{len(cls.tables)}I", cls.data, cls.start+4)
        cls.first = cls.start + next(offset for offset in offsets if offset)

    def test_original(self):
        self.assertEqual(segments(self.data, self.start, self.limit, self.tables),
                         dict(segments=2, pages=3, pages_with_starts=3))

    def test_mutations(self):
        for slot, fmt, value, why in (
            (self.start, "I", 4, "segment count"),
            (self.start+8, "I", 4, "segment starts overlap"),
            (self.first, "I", 28, "chained segment geometry"),
            (self.first+4, "H", 4096, "chained segment geometry"),
            (self.first+6, "H", 1, "chained segment geometry"),
            (self.first+8, "Q", 0, "segment backing"),
            (self.first+16, "I", 7, "chained segment geometry"),
            (self.first+20, "H", 0, "chained segment geometry"),
            (self.first+22, "H", 3, "page start"),
            (self.first+22, "H", 0x4000, "page start"),
        ):
            with self.subTest(slot=slot, value=value):
                changed = bytearray(self.data)
                struct.pack_into("<"+fmt, changed, slot, value)
                with self.assertRaisesRegex(ValueError, "^"+why+"$"):
                    segments(changed, self.start, self.limit, self.tables)


if __name__ == "__main__":
    unittest.main()
