"""Layout checks use real symbols from a reviewed local CI artifact when present."""
import unittest

from entry_telemetry import kernel, placement, tcg

ARTIFACT = tcg.WORK / "kernel/52105531321/mach.opd2511.entrylog"
SHA256 = "00abb072bd1a630f0928121c39f2395816031c95818b6c36ea10709533a86031"


class FirmwareBoundary(unittest.TestCase):
    def test_missing_inherited_controls_do_not_enable_firmware_replay(self):
        for tcr, esr in ((0, 0), (None, 0), (1, -1), (1, None), (True, 0), (1 << 64, 0)):
            with self.assertRaisesRegex(ValueError, "missing inherited TCR or ESR"):
                tcg.verify_firmware(None, None, None, None, None, label=0x51234567, tcr=tcr, esr=esr)
        with self.assertRaisesRegex(ValueError, "geometry"):
            tcg.verify_firmware(None, {}, tcg.FRAME, None, None, label=0x51234567, tcr=1, esr=0)

    def test_incomplete_binary_reference(self):
        for options in (dict(kernel_path=ARTIFACT), dict(kernel_sha256=SHA256), dict(expected_kernel_pa=1)):
            with self.assertRaisesRegex(ValueError, "supply both"):
                placement.compare({}, **options)


@unittest.skipUnless(ARTIFACT.is_file(), "local CI 52105531321 diagnostic")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.review = kernel.admit(ARTIFACT, SHA256)

    def test_high_address_is_not_a_32_bit_observation(self):
        for root, pa, pc in ((0x481b7000, 0x48004000, 0x4854f294),
                             (0x1081b7000, 0x108004000, 0x10854f294)):
            matched = placement.derive(root, self.review, pa)
            self.assertEqual(matched["inferred_logger_pa"], hex(pc))
            self.assertTrue(matched["compared_to_independent_pa"])
            self.assertFalse(matched["allocation_observed"] or matched["image_identity_proven"])
            with self.assertRaisesRegex(ValueError, "inconsistent independent kernel PA"):
                placement.derive(root, self.review, pa ^ (1 << 32))
            for shift in (-4096, 4096, 1):
                with self.assertRaises(ValueError):
                    placement.derive(root+shift, self.review)

    def test_bounds_and_crossing_page_tables(self):
        off = self.review["logger"]["offsets"]["_bootstrap_pagetables"]
        root = off + kernel.memory.PREFIX
        for bad in (0, off, root, root + kernel.memory.LIMIT - kernel.memory.WINDOW):
            with self.assertRaises(ValueError):
                placement.derive(bad, self.review)
        derived = placement.derive(root+0x7fe00000, self.review)
        self.assertEqual(derived["bootstrap_pages_required"], 5)
        self.assertFalse(derived["compared_to_independent_pa"])


if __name__ == "__main__":
    unittest.main()
