"""Read-only real-data regressions and negative in-memory metadata cases."""
import unittest

from . import kpi as k


class Evidence(unittest.TestCase):
    def test_historical_five_root_fileset(self):
        result = k.historical()
        self.assertEqual((result['status'], result['pid1'], result['physical_handoff']), ('HOLD',)*3)
        self.assertFalse(result['new_kpi_authorization'] or result['prelink_admission_changed'] or
                         result['runtime_checked'] or result['signature_validated'])
        self.assertEqual(result['private_semantics'], 'UNVERIFIED')
        self.assertEqual(result['fileset_bindings_matched'], 5169)
        data = result['inputs']
        self.assertEqual((data['versions_checked'],data['kpi_edges'],data['selected_unique'],
                          data['consumer_symbol_pairs'],data['missing_externals'],data['unlisted']),
                         (81,63,176,1185,0,176))
        groups = data['groups']
        for group, expected in [('iokit',(120,0,0)), ('libkern',(40,10,9)), ('private',(16,3,3))]:
            row = groups['com.apple.kpi.'+group]
            self.assertEqual((row['stock_version'],row['native_version']),('27.3.0','25.5.0'))
            self.assertEqual((row['selected'],row['unselected_lines_without_target'],
                              row['unique_unresolved_targets']),expected)
        tables = result['vtables']
        self.assertEqual((len(tables['primary_tables']),tables['contiguous_targets'],
                          tables['same_named_targets'],tables['unnamed_stock_destructors'],
                          tables['reserved_positions']), (9,993,981,12,160))
        self.assertEqual(result['private_declarations']['count'],16)
        self.assertEqual(result['source_bindings'],
                         dict(dispatch_consumers=9, private_consumer_pairs=17, private_direct=17,
                              reserved_direct=5056, same_name_reserved=159, selected_sites=5169,
                              stock_dispatch_between_reserves=96))

    def test_historical_link_roles_and_unchanged_versions(self):
        for role,(path,pin) in k.p.fi.HISTORY.items():
            with self.subTest(role=role):
                image = k.p._image(k.p.LAB/path,pin,2)
                plist = image.plist('__LINKINFO','__symbolsets')
                checked = k._declaration_delta(plist,{})
                self.assertEqual(checked['symbol_sets'],9)
                self.assertEqual(checked['new_exact_declarations'],0)
                plist['SymbolsSets'][0]['CFBundleVersion'] = 'different'
                with self.assertRaisesRegex(ValueError,'metadata or version'):
                    k._declaration_delta(plist,{})

    def test_no_partial_or_aliased_declaration_sets(self):
        path,pin = k.p.fi.HISTORY['noctf']
        image = k.p._image(k.p.LAB/path,pin,2)
        plist = image.plist('__LINKINFO','__symbolsets')
        row = plist['SymbolsSets'][0]
        wanted = {row['CFBundleIdentifier']:{'unit_a','unit_b'}}
        row['Symbols'].append({'SymbolName':'unit_a'})
        with self.assertRaisesRegex(ValueError,'incomplete'):
            k._declaration_delta(plist,wanted)
        row['Symbols'][-1]['AliasTarget'] = 'unit_b'
        with self.assertRaisesRegex(ValueError,'alias or duplicate'):
            k._declaration_delta(plist,wanted)

    def test_missing_stage_digest(self):
        with self.assertRaisesRegex(ValueError,'missing fileset or digest'):
            k.audit(None,None,fileset='stale')


class Contracts(unittest.TestCase):
    def test_primary_table_mismatch(self):
        before = {'example':[({'old'},1,7)]}
        for values in ([], [({'other'},1,7)], [({'old'},1,8)], [({'old'},0,7)]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                k._compare(before,{'example':values},{'old':'example'})

    def test_unconfirmed_adjacent_dispatch(self):
        ref = {0:(k.PREV,'example',1,0), 8:(k.DISPATCH,'another',1,0), 16:(k.NEXT,'example',1,0)}
        with self.assertRaisesRegex(ValueError,'unconfirmed'):
            k._bindings(ref,{k.PREV:{'example'}},{k.PREV:'base'})

    def test_placement_or_attribute_drift(self):
        site = {8:('example','consumer',1,7)}
        for linked in ({}, {16:(4,1,7)}, {16:(5,0,7)}, {16:(5,1,8)}):
            with self.subTest(linked=linked), self.assertRaisesRegex(ValueError,'binding or attribute'):
                k._verify_sites(site,linked,{'example':5},8)


if __name__ == '__main__':
    unittest.main()
