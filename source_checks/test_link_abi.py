"""Static ABI regression with portable rejection cases and optional pinned evidence."""
import os
import unittest

from .link_abi import (COUNT, LARGE, LIB, LOADER, NUMBER, SMALL, SUBTYPES, compare_width,
                       run, table, user_abi, wire_layout)


class Scalars(unittest.TestCase):
    def test_equalities_and_counterexamples(self):
        self.assertEqual(compare_width(SMALL, SMALL), "equal")
        self.assertEqual(compare_width(LARGE, LARGE), "equal")
        for declared, native in ((LARGE, SMALL), (SMALL, LARGE)):
            self.assertEqual(compare_width(declared, native), "EINVAL if comparison reached")

    def test_unsupported(self):
        for args in ((8192, SMALL), (LARGE, 0)):
            with self.assertRaisesRegex(ValueError, "unsupported"):
                compare_width(*args)

    def test_row_identity(self):
        for stride in (8, 24):
            row = (NUMBER+1)*stride
            slots = set(range(stride, (COUNT+1)*stride, stride))
            self.assertEqual(table(slots, row, stride), stride)
            for bad, at in ((slots-{row}, row), (slots | {0}, row), (slots, row+stride),
                            (slots | {(COUNT+1)*stride}, row)):
                with self.assertRaisesRegex(ValueError, "boundary"):
                    table(bad, at, stride)

    def test_unexpected_wire_field(self):
        for kind in ("uint64_t", "unknown_type"):
            fragment = "struct sample {\nuint32_t mwli_version;\n"+kind+" mwli_page_size;\n};"
            with self.assertRaisesRegex(ValueError, "wire field"):
                wire_layout(fragment, "sample")

    def test_unpinned_input(self):
        for bad in (bytes(16), bytearray(16)):
            with self.assertRaisesRegex(ValueError, "unpinned"):
                user_abi(LOADER, SUBTYPES[0], memoryview(bad), 16)


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "requires archived 26C5035r and EL1 files")
class Pinned(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run()

    def test_kernel_dispatch(self):
        for role in ("apple", "project"):
            record = self.report[role]
            self.assertEqual(record["dispatch_index"], 550)
            self.assertEqual(record["row_fields"], [1, 4, 16])
            self.assertEqual(record["argument_offsets"], [0, 8, 16, 24])
        self.assertEqual(self.report["apple"]["page_comparison"], "constant 16384")
        self.assertEqual(self.report["project"]["page_comparison"], "1 << _PAGE_SHIFT_CONST")
        self.assertEqual(list(self.report["bsd_page_size"].values()), [4096]*4)

    def test_disk_fields(self):
        for s in SUBTYPES:
            user = self.report["recovery"]
            self.assertEqual(user[LIB][hex(s)]["number"], 550)
            row = user[LOADER][hex(s)]
            self.assertTrue(row["local_processing_edge"])
            for k in ("number", "version", "region_bytes"):
                self.assertEqual(row[k], self.report["declarations"][k])
            self.assertEqual(row["chains_offset"], self.report["declarations"]["header_bytes"])
            self.assertFalse(row["call_observed"])

    def test_observation_boundary(self):
        self.assertEqual(self.report["conditional_per_subtype"],
                         dict(files=9, regions=12, pages=33, disk_width=16384))
        for key in ("guest_call_observed", "actual_mode_known", "guest_mapping_proven", "pid1_cause_proven"):
            self.assertFalse(self.report[key])


if __name__ == "__main__":
    unittest.main()
