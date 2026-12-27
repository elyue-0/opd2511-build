"""Focused controls for the read-only source receipt. Detached dictionaries only."""
from copy import deepcopy
from hashlib import sha256
import json
import os
import unittest

from . import pthread_source as source


class Controls(unittest.TestCase):
    def test_read_only_git_operations(self):
        for operation in ("fetch", "apply", "checkout", "compile"):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "read-only"):
                source.git(None, operation)

    def test_missing_manifest(self):
        with self.assertRaisesRegex(ValueError, "patch order"):
            source.ordered([])


@unittest.skipUnless(os.getenv("OPD_PTHREAD_SOURCE") == "1", "needs the local public cache and sealed link")
class Sealed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = source.review()
        cls.ci = source.objects(source.ROOT, source.CI, source.CI_TREE, source.CI_FILES, source.CI_LIST)
        cls.uni = source.objects(source.CACHE, source.UNIXNU, source.UNI_TREE, source.UNI_FILES,
                                 source.UNI_LIST, source.UNI)
        cls.b35 = json.loads(cls.ci["b35/locks.json"])
        cls.b36 = json.loads(cls.ci["b36/providers.json"])
        cls.profile = source.tomllib.loads(cls.uni[source.PROFILE].decode())
        cls.row = json.loads(source.kernel.h.sealed(
            source.LAB/"round4/main/enforced/52137415235/result.json", source.RESULT, 15936))

    def test_evidence_boundaries(self):
        data = self.result
        self.assertEqual(data["recorded"]["profile_tag"], "libpthread-539.100.4")
        self.assertEqual(data["binary"]["identity"]["module_label"], "519.120.4")
        self.assertEqual(data["binary"]["apple_units_with_individual_debug_archive_records"], 0)
        self.assertEqual(data["patches"]["bootstrap_index"], 31)
        self.assertIsNone(data["per_apple_object_source_binding"])
        self.assertFalse(data["apple_tree_independently_rehashed"])
        self.assertFalse(data["provider_archive_independently_rehashed"])
        raw = (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()
        self.assertEqual(sha256(raw).hexdigest(),
                         "e0864b1a06d0a5fc4fba0f799d5610ef5ebf6ef305ee9ad463f5595b78af1307")

    def test_revision_and_profile(self):
        for key in ("tree", "repo", "commit", "dest"):
            lock = deepcopy(self.b36)
            lock["libpthread"][key] = ""
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "libpthread lock"):
                source.manifest(self.b35, lock, self.profile, self.row)
        profile = deepcopy(self.profile)
        ref = next(i for i in profile["source"] if i["name"] == "libpthread")
        ref["ref"] = "libpthread-519.120.4"
        with self.assertRaisesRegex(ValueError, "profile and provider revision"):
            source.manifest(self.b35, self.b36, profile, self.row)

    def test_source_order_and_coverage(self):
        rows = deepcopy(self.b35["patches"])
        rows[29], rows[30] = rows[30], rows[29]
        with self.assertRaisesRegex(ValueError, "patch order"):
            source.ordered(rows)
        rows[29], rows[30] = rows[30], rows[29]
        rows[30]["sha"] = "0"*40
        with self.assertRaisesRegex(ValueError, "patch manifest"):
            source.ordered(rows)
        without_patch = {**self.uni, source.PROVIDER_PATCH: b""}
        with self.assertRaisesRegex(ValueError, "diff scope"):
            source.patches(self.b35["patches"], without_patch)
        for filename in (source.RECIPE, source.LINK):
            with self.subTest(filename=filename), self.assertRaisesRegex(ValueError, "recipe step"):
                source.recipe(self.ci, {**self.uni, filename: b""})

    def test_unrelated_receipt_or_image(self):
        for path in (("revision",), ("pins", "libpthread"), ("providers", "libpthread", "sha256"),
                     ("pthread_bootstrap", "sha256"), ("links", "standalone", "static", "sha256")):
            row = deepcopy(self.row)
            obj = row
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = "0"*64
            with self.subTest(path=path), self.assertRaises(ValueError):
                source.receipt(row)


if __name__ == "__main__":
    unittest.main()
