"""Exercises the strict-run evidence and metadata rejection paths only."""
import unittest

from . import private_abi as a


class Compatibility(unittest.TestCase):
    def test_real_source_and_exports(self):
        report = a.audit()
        self.assertEqual(report['status'],'HOLD')
        self.assertIsNone(report['restore_metadata'])
        self.assertFalse(report['runtime_checked'] or report['authorization_inferred'])
        e = report['exports']
        self.assertEqual((e['all_stock_modules'],e['retired_exports'],e['retired_strong_or_weak_users']),
                         (369,11,0))
        self.assertEqual((e['selected_export_records'],e['selected_private_dependencies']), (176,9))
        self.assertFalse(e['symbol_sets_changed'])
        self.assertEqual(e['export_classes_sha256'],
                         '59fa2ddeba67a61e71cfdaf29bcda62880ab2f49678249da9db215b411c93378')
        contracts = report['contracts']
        self.assertEqual(contracts['implementation_names'],16)
        self.assertEqual(sum(contracts['source_categories'].values()),16)
        self.assertEqual(contracts['source_categories']['mandatory_enforcement'],3)
        self.assertEqual(contracts['source_bodies_sha256'],
                         'a92b19cf3c684406802e6ccfc30bd7029ab9d6ef6afd5a7f1fc02516c67239fe')

    def test_native_and_stock_deployments_are_distinct(self):
        new = a.p._image(a.d.LAB/'enforced'/a.RUN/a.p.NATIVE,a.KERNEL,2)
        self.assertEqual(a._commands(new.data),{a.IOS:(27<<16,27<<16)})
        with self.assertRaisesRegex(ValueError,'invalid arm64'):
            a._commands(new.data[:32])
        with self.assertRaisesRegex(ValueError,'universal'):
            a._slices(new.data)

    def test_incorrect_image_pin(self):
        with self.assertRaisesRegex(ValueError,'wrong bytes'):
            a.p._image(a.d.LAB/'enforced'/a.RUN/a.p.NATIVE,a.p.fi.HISTORY['noctf'][1],2)

    def test_missing_dependency(self):
        rows = a.p._json(a.EVIDENCE/'a07/review-full.json',a.REVIEW)['images']
        self.assertEqual(len(a._closure(rows)),60)
        del rows[a.ENTRY[1]]
        with self.assertRaisesRegex(ValueError,'absent required'):
            a._closure(rows)

    def test_implementation_name_boundaries(self):
        sample = 'record_more(int i)\n{\n}\nrecord(int i)\n{\n}\n'
        self.assertEqual(a._functions(sample,'_record'),['record(int i)\n{\n}\n'])
        self.assertFalse(a._functions(sample,'_missing'))


if __name__ == '__main__':
    unittest.main()
