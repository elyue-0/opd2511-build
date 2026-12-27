"""Exercise both legal property alignments and malformed widths on the host."""
from itertools import product
from pathlib import Path
from struct import pack
import tempfile
import unittest

from board_timing.host import DERIVED, audit
from boot_contract import dram

BASE, SIZE = 0x118004000, 0x300000000


class DramTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dt, _, _ = audit.sources(audit.WORKSPACE, DERIVED)
        cls.tmp = tempfile.TemporaryDirectory(prefix="opd-dram-test-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.work = Path(cls.tmp.name)
        dram.compile_readers(cls.work)

    def tree(self, properties):
        return self.dt.node("device-tree", children=[self.dt.node("chosen", properties)])

    def test_property_alignments(self):
        for prefix, middle in product((False, True), repeat=2):
            props = [("before", b"")] if prefix else []
            props += [("dram-base", pack("<Q", BASE))]
            if middle:
                props.append(("between", b""))
            props.append(("dram-size", pack("<Q", SIZE)))
            blob = self.tree(props)
            fields = dram.run(self.work, blob)
            base, size, start, end = fields
            self.assertEqual((base, size), (BASE, SIZE))
            self.assertEqual((start % 8, end % 8), (4 * prefix, 4 * (prefix == middle)))
            if start % 8 or end % 8:
                self.assertEqual(dram.run(self.work, blob, original=True, reject="unaligned"),
                                 "580" if start % 8 else "581")
            else:
                self.assertEqual(dram.run(self.work, blob, original=True), fields)

    def test_both_prop_widths(self):
        for field, width in product(("dram-base", "dram-size"), (None, 0, 1, 4, 7, 9, 12, 16)):
            props = {"dram-base": pack("<Q", BASE), "dram-size": pack("<Q", SIZE)}
            if width is None:
                del props[field]
            else:
                props[field] = bytes(width)
            with self.subTest(field=field, width=width):
                dram.run(self.work, self.tree(list(props.items())), reject=field)


if __name__ == "__main__":
    unittest.main()
