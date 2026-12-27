"""Reject unreviewed layouts using detached scalar records only."""
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from . import pthread_abi as abi


class Controls(unittest.TestCase):
    def test_unknown_operands(self):
        for op in (abi.user.direct, abi.user.page_reference, abi.user.immediate):
            with self.subTest(name=op.__name__), self.assertRaises(ValueError):
                op(*(0, 0, 0) if op is abi.user.page_reference else (0, 0))

    def test_public_mask_and_size(self):
        self.assertEqual(abi.PUBLIC.size, 56)
        self.assertEqual(abi.PROVIDED & abi.REQUIRED, 0x4000001e)


MEDIA = os.getenv("OPD_DESKTOP_MEDIA")


@unittest.skipUnless(MEDIA, "requires the original recovery volume and all three pinned links")
class Originals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = abi.review(Path(MEDIA))

    def test_frozen_products(self):
        data = self.report
        self.assertEqual(set(data["kernel"]["links_sha256"]), {"ordinary", "entrylog", "armvirt"})
        self.assertEqual(data["client"]["registration_route"],
                         ["___pthread_init", "__pthread_bsdthread_init", "___bsdthread_register"])
        self.assertEqual(data["client"]["declared_bytes"], 60)
        self.assertEqual(data["comparison"]["transfer_limit"], 56)
        self.assertEqual(data["comparison"]["excluded_suffix_bytes"], 4)
        encoded = (json.dumps(data, indent=2, sort_keys=True)+"\n").encode("ascii")
        self.assertEqual(sha256(encoded).hexdigest(),
                         "ea9359cff91fb7390ae081c0d1de65b6cf6261e616141099742cac97a7cde31a")

    def test_no_runtime_claim(self):
        seen = self.report["comparison"]
        for name in ("syscall_result", "initializer_completed", "dispatch_queue_setup_completed",
                     "runtime_callback_registered", "suffix_role"):
            self.assertIsNone(seen[name])
        self.assertFalse(seen["user_pages_read"] or seen["el0_observed"])

    def test_unknown_client(self):
        client = self.report["client"]
        provider = self.report["kernel"]["common_fields"]
        for k, v in (("selector", 367), ("declared_bytes", 56), ("dispatch_queue_offset", 0),
                     ("required_if_positive", "0x4000003e"), ("unclassified_word_at_56", 0)):
            with self.subTest(field=k), self.assertRaises(ValueError):
                abi.compare({**client, k: v}, provider)

    def test_unknown_provider(self):
        client = self.report["client"]
        provider = self.report["kernel"]["common_fields"]
        for k, v in (("selector", 0), ("arguments", 6), ("callback_table_version", 1),
                     ("registration_slot", 224), ("forwarded_user_fields", 7),
                     ("maximum_copy_bytes", 60), ("version_matches_supplied_size", False),
                     ("reply_version", 60), ("positive_base_features", "0x1df")):
            with self.subTest(field=k), self.assertRaises(ValueError):
                abi.compare(client, {**provider, k: v})


if __name__ == "__main__":
    unittest.main()
