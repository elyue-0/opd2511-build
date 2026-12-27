"""Synthetic descriptors, with no address used outside the host process."""
from pathlib import Path
import tempfile
import unittest

from boot_contract import regions as r


class RegionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dt, _, _ = r.sources.sources(r.sources.WORKSPACE, r.DERIVED)
        tmp = tempfile.TemporaryDirectory(prefix="opd-region-test-")
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = r.compile_probe(Path(tmp.name))

    def test_head_boundary(self):
        for span, reserve in ((r.WINDOW, 32*r.MIB), (4096*r.MIB, 64*r.MIB)):
            data = r.projected(self.dt, span=span, outside=False)
            result = r.run(self.exe, data)
            self.assertEqual(result["reserve"], reserve)
            self.assertEqual(result["memSizeActual"], span-3*r.PAGE)
            r.run(self.exe, r.projected(self.dt, span=span, early=True), reject_head=True)

    def test_exclusion_capacity(self):
        for slots, count, lost in ((1, 1, 6), (2, 2, 3), (8, 2, 3)):
            data = r.projected(self.dt, slots=slots)
            result = r.run(self.exe, data)
            self.assertEqual(result["excluded_count"], count)
            self.assertEqual(result["excluded_bytes"], lost*r.PAGE)
            self.assertEqual(result["early_table_bytes"], r.PAGE)
            # Preserve the unsorted map's contents while rotating its first row.
            other = data[:-240]+data[-192:]+data[-240:-192]
            self.assertEqual(result, r.run(self.exe, other))

    def test_outside(self):
        for kept, disable, count, size in (
            (False, False, 1, 4*r.MIB),
            (True, False, 2, 4*r.MIB-r.PAGE),
            (True, True, 0, 0),
        ):
            result = r.run(self.exe, r.projected(self.dt, kept=kept, disable=disable))
            self.assertEqual(result["outside_loader_bytes"], 6*r.MIB-65536)
            self.assertEqual(result["outside_xnu_count"], count)
            self.assertEqual(result["outside_xnu_bytes"], size)


if __name__ == "__main__":
    unittest.main()
