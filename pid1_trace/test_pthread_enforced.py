"""Controls for the opt-in strict standalone link regression."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import unittest

from . import pthread_enforced as audit


class Controls(unittest.TestCase):
    def test_three_link_identity_unchanged(self):
        self.assertEqual(set(audit.kernel.PRODUCTS), {"ordinary", "entrylog", "armvirt"})
        self.assertNotIn(audit.kernel.ENFORCED[1], {p[1] for p in audit.kernel.PRODUCTS.values()})

    def test_unreviewed_subtype_or_platform(self):
        for subtype, kind, platform in ((0x80000002, 2, 2), (2, 2, 2), (0xc0000002, 12, 2),
                                        (0xc0000002, 2, 1)):
            prefix = struct.pack("<8I", 0xfeedfacf, 0x100000c, subtype, kind, 1, 32, 0, 0)
            build = struct.pack("<8I", 50, 32, platform, 0x1b0000, 0x1b0000, 1, 3, 0x3bd0100)
            with self.subTest(subtype=subtype, kind=kind, platform=platform), self.assertRaises(ValueError):
                audit.header(prefix+build)


PREVIOUS = os.getenv("OPD_PTHREAD_PREVIOUS")


@unittest.skipUnless(PREVIOUS, "requires the exact old report and the enforced standalone")
class Frozen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = audit.review(Path(PREVIOUS))

    def test_release_and_claims(self):
        result = self.data
        target = result["linked_identity"]
        self.assertEqual((target["arm64e_subtype"], target["darwin_release"], target["module_label"]),
                         ("0xc0000002", "25.5.0", "519.120.4"))
        self.assertIsNone(target["linked_libpthread_source_revision"])
        self.assertFalse(result["original_client_reparsed"] or result["original_links_reparsed"])
        self.assertIsNone(result["comparison"]["syscall_result"])
        self.assertEqual(result["comparison"]["excluded_suffix_bytes"], 4)
        raw = (json.dumps(result, sort_keys=True, indent=2)+"\n").encode("ascii")
        self.assertEqual(sha256(raw).hexdigest(),
                         "5f649c6df4775ea571c956456af2d1c29585545d4e4ca96b3c262cf186e05d0e")

    def test_reject_each_missing_field(self):
        record = audit.original(Path(PREVIOUS))
        fields = self.data["linked_fields"]
        self.assertEqual(len(fields), 16)
        with self.assertRaisesRegex(ValueError, "linked syscall"):
            audit.compare(record, {**fields, "version_matches_supplied_size": 1})
        for name in fields:
            with self.subTest(field=name), self.assertRaisesRegex(ValueError, "linked syscall"):
                audit.compare(record, {k: v for k, v in fields.items() if k != name})


if __name__ == "__main__":
    unittest.main()
