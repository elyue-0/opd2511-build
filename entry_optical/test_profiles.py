"""Read-only integration with both captured virtual twins, where available."""
import base64
from dataclasses import replace
from hashlib import sha256
import re
import unittest
from unittest.mock import patch

from board_entry_memory.check import WORK
from entry_optical import reference, sequence


class Profiles(unittest.TestCase):
    def test_profiles_disjoint(self):
        values = list(sequence.CANDIDATES.values())
        for field in ("source","size","pe_sha256","manifest_sha256","orange","yellow"):
            self.assertEqual(len({getattr(v,field) for v in values}),len(values))
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            sequence.reviewed("d68e303d")

    def test_retained_builds_and_references(self):
        if any(not (WORK/"entry-integration"/v.source).is_dir()
               for v in sequence.CANDIDATES.values()):
            self.skipTest("two retained private workspaces required")
        for key, candidate in sequence.CANDIDATES.items():
            other, = (v for v in sequence.CANDIDATES.values() if v != candidate)
            with self.subTest(key=key):
                profile = sequence.reviewed(key)
                self.assertEqual(profile.orange,candidate.orange)
                self.assertEqual(profile.yellow,candidate.yellow)
                self.assertEqual(profile.review["memory"]["sha256"],sequence.KERNEL)
                self.assertEqual(profile.layout(0x829b7000)["inferred_window_pa"],"0x82800000")
                with self.assertRaisesRegex(ValueError,"policy"):
                    profile.layout(0x481b7000)  # real ArmVirt address with valid XNU alignment
                html = reference.page(key)
                png = re.findall('data:image/png;base64,([^"]+)',html)
                self.assertEqual([sha256(base64.b64decode(p,validate=True)).hexdigest() for p in png],
                                 list(reference.VM[key][3:]))
                self.assertNotIn("<script",html)
                self.assertNotIn(f"0x{other.orange:08X}",html)
                for invalid in (replace(candidate,orange=other.orange),
                                replace(candidate,manifest_sha256=other.manifest_sha256),
                                replace(candidate,pe_sha256=other.pe_sha256)):
                    with patch.dict(sequence.CANDIDATES,{key:invalid}):
                        with self.assertRaises(ValueError):
                            sequence.reviewed(key)


if __name__ == "__main__":
    unittest.main()
