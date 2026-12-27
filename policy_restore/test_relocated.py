"""Two strict collection layouts. Operates only on saved evidence."""
from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
import unittest

from . import measured as f, relocated as rel
from .derive import canonical, ROOT
from platform_lab import policy_sample

m, p = f.m, f.m.p
ARCHIVE = ROOT/'policy_restore'
RECORDS = ARCHIVE/'receipts'/str(m.DELAYED.run)
OBS = ARCHIVE/'observations'


class Review(unittest.TestCase):
    def test_independent_intake_and_map(self):
        for layout, other in ((f.ORIGINAL, f.DELAYED), (f.DELAYED, f.ORIGINAL)):
            folder = ARCHIVE/'receipts'/str(layout.build.run)
            rows = [p._json(folder/n, layout.proofs[n]) for n in ('input.json', 'review.json')]
            m.validate(rows[0], layout.build)
            f.scope(rows[1], layout)
            self.assertEqual(rows[0]['inputs'], rows[1]['inputs'])
            self.assertIs(f.select(layout.apfs), layout)
            with self.assertRaises(ValueError):
                m.validate(rows[0], other.build)
            with self.assertRaises(ValueError):
                f.scope(rows[1], other)
            with self.assertRaises(ValueError):
                f.scope(rows[1], replace(layout, pair=other.pair))
            with self.assertRaises(ValueError):
                m.validate(rows[0], replace(layout.build, run=other.build.run))
            for name in ('intake', 'result'):
                self.assertEqual(m.digest(folder/(name+'.json')),
                                 layout.build.intake if name == 'intake' else layout.build.receipt)
        for pin in (f.PAIR, f.COLD_PAIR, f.COLD_MAP, f.MAP, p.OLD_MAP, None):
            with self.assertRaises(ValueError):
                f.select(pin)

    def test_cold_product_substitution(self):
        row = p._json(RECORDS/'review.json', f.COLD_PROOFS['review.json'])
        for key, bad in [('linked_sha256', row['cold_start']['linked_sha256']), ('bytes', 1048),
                         ('relocations', 19), ('runtime_checked', 0), ('text_sha256', f.MAP)]:
            example = deepcopy(row)
            example['filesets']['apfs']['kernel_policy']['cold_start'][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.scope(example, f.DELAYED)
        self.assertEqual(row['filesets']['pair']['kernel_policy']['cold_start'],
                         row['filesets']['apfs']['kernel_policy']['cold_start'])

    def test_callbacks(self):
        for layout in (f.ORIGINAL, f.DELAYED):
            row = dict(run_id=layout.build.run, review_sha256=layout.proofs['review.json'],
                       map_sha256=layout.mapping, physical_handoff='HOLD', user_space_authorized=False)
            meta = dict(sha256=layout.apfs, strict_measurement=row)
            pin, _, callback = policy_sample.profile(meta)
            self.assertEqual(pin, layout.apfs)
            self.assertEqual(callback, policy_sample.CALLBACK if layout is f.ORIGINAL else policy_sample.COLD_CALLBACK)
            for key, value in [('physical_handoff', 'GO'), ('user_space_authorized', 0), ('map_sha256', f.PAIR),
                               ('run_id', True), ('review_sha256', f.MAP)]:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    policy_sample.profile(dict(meta, strict_measurement={**row, key:value}))

    def test_published_holds(self):
        a, b = (p._json(OBS/f'{item.build.run}-recovery.json') for item in (f.ORIGINAL, f.DELAYED))
        self.assertEqual({k for k in a.keys() | b.keys() if canonical(a[k]) != canonical(b[k])},
                         {'kernel_sha256', 'run_id', 'result_sha256'})
        aperture = p._json(OBS/f'{f.DELAYED.build.run}-aperture.json')
        self.assertEqual(aperture['kernel_sha256'], f.COLD_APFS)
        self.assertEqual(aperture['snapshots'], b['root_stops']+b['bsd_stops'])
        self.assertEqual(aperture['bsd_task']['verified_el1t_stops'], 23)
        self.assertIs(aperture['bsd_task']['user_pages_read'], False)
        self.assertIs(aperture['bsd_task']['el0_observed'], False)


@unittest.skipUnless(all(k in os.environ for k in ('OPD_ENFORCED_MAPPING', 'OPD_DELAYED_MAPPING')),
                     'requires the two private authenticated layouts')
class Images(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, cls.new = (Path(os.environ[k]) for k in ('OPD_ENFORCED_MAPPING', 'OPD_DELAYED_MAPPING'))

    def test_images_and_observers(self):
        expected = p._json(OBS/f'{f.DELAYED.build.run}-relocated.json')
        self.assertEqual(canonical(rel.compare(self.old, self.new)), canonical(expected))
        with self.assertRaises(ValueError):
            rel.compare(self.new, self.old)

    def test_maps(self):
        a, b = [p._json(d/'apfs/kernel.map.json', layout.mapping)
                for d, layout in ((self.old, f.ORIGINAL), (self.new, f.DELAYED))]
        rel.mappings(a, b)
        changed = next(k for k in b['functions'] if a['functions'][k] != b['functions'][k])
        same = next(k for k in b['functions'] if a['functions'][k] == b['functions'][k])
        temp = deepcopy(b)
        # Preserve totals while making two function targets individually wrong.
        temp['functions'][changed] = a['functions'][changed]
        temp['functions'][same]['native'] = hex(int(a['functions'][same]['native'], 16)+32)
        with self.assertRaises(ValueError):
            rel.mappings(a, temp)
        for field in ('missing', 'data', 'functions', 'inputs'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rel.mappings(a, {**b, field:{}})

    def test_entry_inside_actual_collection(self):
        native = p._image(self.new/'apfs'/p.NATIVE, m.DELAYED.noctf, 2)
        kc = p._image(self.new/'apfs/kernel.macho', f.COLD_APFS, 12)
        image = p.sec.Mach(kc.data, kc.files[p.cc.KERNEL][1], 2)
        expected = p._json(RECORDS/'review.json', f.COLD_PROOFS['review.json'])
        before = expected['cold_start']
        after = p._cold_entry(native, image, before)
        self.assertEqual(after, expected['filesets']['apfs']['kernel_policy']['cold_start'])
        with self.assertRaises(ValueError):
            p._cold_entry(native, image, after)
