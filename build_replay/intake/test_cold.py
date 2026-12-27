"""Keep the original and the second strict source profiles disjoint at import."""
from copy import deepcopy
from pathlib import Path
import unittest

from build_replay.enforced import stacks
from policy_restore import final_image
from . import checks, frozen


class Profiles(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[2]/'policy_restore/receipts'/str(frozen.RUN)
        self.row = frozen.pinned(folder/'result.json', frozen.REPORT)

    def test_original_is_not_an_overlay(self):
        checks(self.row, frozen.REVISION)
        with self.assertRaisesRegex(ValueError, 'wrong cold entry profile'):
            checks(self.row, frozen.REVISION, cold_stacks=True)
        self.row['links']['standalone']['cold_start'] = {}
        with self.assertRaisesRegex(ValueError, 'unexpected cold range'):
            checks(self.row, frozen.REVISION)

    def test_added_metadata_alone_is_insufficient(self):
        report = dict(self.row, cold_stacks=dict(stacks.PROFILE))
        with self.assertRaisesRegex(ValueError, 'wrong cold entry profile'):
            checks(report, frozen.REVISION)
        with self.assertRaisesRegex(ValueError, 'unverified policy derivation'):
            checks(report, frozen.REVISION, cold_stacks=True)
        for key in stacks.PROFILE:
            bad = deepcopy(report)
            bad['cold_stacks'][key] = 'wrong'
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'cold source receipt'):
                checks(bad, frozen.REVISION, cold_stacks=True)

    def test_bad_product_or_flag(self):
        report = dict(self.row, cold_stacks=dict(stacks.PROFILE))
        report['policy_restore']['source_sha256'] = stacks.TREE
        for mode in final_image.ROLES:
            row, _ = final_image._product(report, mode)
            key = 'prelink_cold_start' if mode == 'noctf' else 'cold_start'
            row[key] = dict(bytes=1052, relocations=20, text_sha256=stacks.cold.STAGED_SHA,
                            linked_sha256='a'*64, runtime_checked=False)
        for mode in final_image.ROLES:
            for field, value in (('bytes', 1052.0), ('relocations', 19), ('text_sha256', 'a'*64),
                                 ('runtime_checked', 0), ('linked_sha256', 'q'*64), ('extra', 1)):
                bad = deepcopy(report)
                item, _ = final_image._product(bad, mode)
                final_image._cold_record(item, mode)[field] = value
                with self.subTest(mode=mode, key=field), self.assertRaisesRegex(ValueError, 'unverified cold range'):
                    checks(bad, frozen.REVISION, cold_stacks=True)
        for flags in ([1, 1, 0], [True]*3):
            bad = deepcopy(report)
            bad['policy_restore']['initial_values'] = flags
            with self.assertRaisesRegex(ValueError, 'unverified policy derivation'):
                checks(bad, frozen.REVISION, cold_stacks=True)
