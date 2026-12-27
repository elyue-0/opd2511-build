"""Negative controls using only in-memory copies of archived observations."""
import argparse
from pathlib import Path
import struct
import unittest

if __package__:
    from . import check as gate
else:
    import check as gate

chain = records = None


class Controls(unittest.TestCase):
    def test_reservation_boundaries(self):
        pa = 0x48004000
        beginning = pa & -gate.BLOCK
        top = beginning + gate.WINDOW
        span = (beginning, pa+gate.WINDOW-beginning)
        gate.reservation(pa, top, span)
        for case in ((pa, top, (pa, gate.WINDOW)),             # missing first 16 KiB
                     (pa, top, (beginning, gate.WINDOW)),      # missing last 16 KiB
                     (pa, top+16384, span),                    # only in the firmware allocation
                     (pa+gate.PAGE, top, span)):               # wrong VA/PA congruence
            with self.assertRaises(ValueError):
                gate.reservation(*case)

    def test_one_reserved_page(self):
        start = 5 << 30
        end = start + gate.WINDOW + gate.LINK % gate.BLOCK
        full = [(start, end)]
        self.assertEqual(gate.count_windows(full, end), 1)
        self.assertEqual(gate.count_windows(full, 1 << 32), 0)
        for page in (start, start+2*gate.BLOCK, end-gate.PAGE):
            split = gate.exclude(full, [(page, page+gate.PAGE)])
            self.assertEqual(gate.count_windows(split, end), 0)

    def test_real_map_and_semantic_drift(self):
        if not gate.B8.exists():
            self.skipTest("private B8 map unavailable")
        table = gate.read(gate.B8/"bootenv.json")["memory_map"]
        rows = gate.decode(table)
        index, span = gate.conventional_first(rows)
        self.assertEqual(index, 98)
        policy = gate.read(gate.B28/"evidence/reservation-adjudication.json", gate.RANGES)
        deny = [(int(d["start"], 16), int(d["end_exclusive"], 16))
                for d in policy["augmented_deny_metadata"]]
        self.assertEqual(gate.extent(gate.intersect(span, deny)), 100646912)
        table["descriptors"][index]["type"] = 2
        with self.assertRaisesRegex(ValueError, "descriptor hash"):
            gate.decode(table)

    def test_shifted_l2_mapping(self):
        if chain is None:
            self.skipTest("supply a saved --chain")
        regs = gate.read(chain/"before_tcr.json")
        root, pa = int(regs["x25"], 16), int(regs["x23"], 16)
        blob = bytearray((chain/"bootstrap.bin").read_bytes())
        gate.bootstrap(blob, root, pa)
        for table, va in ((0, pa), (gate.PAGE, gate.LINK)):
            changed = blob.copy()
            entry, = struct.unpack_from("<Q", blob, table+8*(va >> 30 & 511))
            slot = (entry & 0xfffffffff000)-root+8*(va >> 21 & 511)
            changed[slot+2] ^= 0x20  # one L2 block, permissions unchanged
            with self.assertRaisesRegex(ValueError, "mapping drift"):
                gate.bootstrap(changed, root, pa)

    def test_archive_is_not_board_authorization(self):
        if records is None or chain is None:
            self.skipTest("supply --records and a saved --chain")
        r = gate.review(records, chain)
        self.assertEqual(r["b28"]["physical_ebs"], "UNOBSERVED")
        self.assertEqual(r["physical_handoff"], "HOLD")
        self.assertFalse(r["allocation_authorized"] or r["boot_demonstrated"])
        self.assertEqual(r["common_starts_below_4GiB"], 0)
        self.assertEqual(r["common_overlapping_starts"], 5964)
        self.assertLess(r["maximum_low_span"], r["qemu"]["payload_bytes"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, required=True)
    cli.add_argument("--records", type=Path, required=True)
    args = cli.parse_args()
    chain, records = args.chain, args.records
    unittest.main(argv=[__file__], verbosity=2)
