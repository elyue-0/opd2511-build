"""Local real-image regression and malformed-evidence rejection. No image writes."""
from copy import deepcopy
import unittest

from . import prelink as p


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder, cls.pin = p.HISTORY['apfs']
        cls.mapper = p._json(cls.folder/'kernel.map.json', p.OLD_MAP)
        cls.stock = p._image(p.STOCK, p.sec.KC_SHA, 12)
        cls.native = p._image(cls.folder/p.NATIVE, p.fi.HISTORY['noctf'][1], 2)
        cls.chosen = p.sec.closure(p._metadata(cls.stock), p.ROOTS['apfs'])

    def test_historical_filesets_are_held(self):
        result = p.historical()
        self.assertEqual(result['status'], 'HOLD')
        self.assertEqual(result['physical_handoff'], 'HOLD')
        self.assertFalse(result['boot_demonstrated'] or result['fileset_created'] or
                         result['legacy_chain_admitted'] or result['user_space_authorized'])
        self.assertEqual(set(result['holds']), {'historical_control', 'native_policy', 'embedded_policy',
                         'declared_kpi_incomplete', 'stack_import_difference', 'omitted_personalities',
                         'unowned_stock_executable_bytes'})
        for role, expected in {'pair': (53, 831, 147, 130540, 13364, 5024, 354),
                               'apfs': (81, 1704, 176, 143587, 26411, 13947, 350)}.items():
            inputs, kc = result['inputs'][role], result['filesets'][role]
            self.assertEqual((inputs['version_edges'], inputs['strong_unique'], inputs['undeclared_kpi_unique'],
                              kc['chain_slots'], kc['kext_slots'], kc['kext_retargeted'],
                              kc['excluded_stock_code_members']), expected)
            self.assertEqual(inputs['missing_strong'], 0)
            self.assertEqual(kc['kernel_policy']['failed'], result['native_failed'])
            self.assertEqual(len(result['native_failed']), 6)
            self.assertFalse(kc['kernel_policy']['static_match'])
            self.assertEqual(kc['kernel_policy']['dependencies'], 41)
            self.assertTrue(kc['kernel_policy']['startup_registered'])
            self.assertEqual(kc['named_targets'], 3717)
            self.assertEqual(kc['missing_outside_closure'], 139)
            self.assertEqual(kc['split_records'], 444304)
            self.assertEqual(kc['ordinary_map_differences'], 1)
            self.assertEqual(len(kc['replaced_by_embedded_text']), 8)

    def test_ambiguous_or_wrong_name_map(self):
        for key in ('conflict', 'name', 'selected', 'method'):
            mapping = deepcopy(self.mapper)
            if key == 'conflict':
                mapping['conflicts'] = ['unresolved']
            elif key == 'name':
                next(iter(mapping['functions'].values()))['name'] = 'invalid'
            elif key == 'selected':
                next(iter(mapping['missing'].values()))['referrers'].append(p.AMFI)
            else:
                mapping['method'] = 'unknown'
            with self.subTest(case=key), self.assertRaises(ValueError):
                p._pairing(mapping, self.stock, self.native, self.chosen)

    def test_target_integrity(self):
        with self.assertRaisesRegex(ValueError, 'input drift'):
            p._json(self.folder/'summary.json', p.OLD_MAP)
        with self.assertRaisesRegex(ValueError, 'wrong bytes'):
            p._image(self.folder/p.NATIVE, self.pin, 2)
        with self.assertRaisesRegex(ValueError, 'independent SHA'):
            p._pin('')

    def test_exact_summary_and_evidence(self):
        address = p._locks()
        row = p._json(self.folder/'kernel.json')
        summary = p._json(self.folder/'summary.json')
        def validate(record, stamp):
            p._record(record,stamp,'apfs',self.chosen,self.mapper['inputs'],self.pin,
                      row['candidate_bytes'],p.OLD_REV,address)
        validate(row, summary)
        for k,v in [('closure',self.chosen[:-1]), ('matcher_signature',p.OLD_MAP),
                    ('page_size',16384), ('mapping_complete',False),
                    ('early_security_init',{}), ('candidate_sha256',p.OLD_MAP)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                validate({**row,k:v},summary)
        for k,v in [('revision',''), ('roots',list(p.ROOTS['pair'])), ('candidate_bytes',0),
                    ('rc',False), ('missing_sites',1)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                validate(row,{**summary,k:v})

    def test_history_is_not_intake(self):
        with self.assertRaisesRegex(ValueError,'intake or native'):
            p._intake(p._json(self.folder/'summary.json'), {}, p.OLD_REV, p.OLD_MAP)


class ReceiptShape(unittest.TestCase):
    """Test only the A12 field binding, without producing any artifact or real receipt."""
    def test_distinct_roles_revisions_and_attempts(self):
        report = dict(revision='unit',links=dict(collection={},standalone={}))
        info = dict(status='ENCRYPTED_PACKAGES_MATCH', report_written=True, revision='unit', run_id=1,
                    attempt=2, metadata_sha256='1'*64, report_sha256='2'*64, decrypted=False,
                    plaintext_verified=False, user_space_authorized=False, code_signature_qualified=False,
                    runtime_trust='UNVERIFIED', physical_handoff='HOLD', products={}, artifacts={})
        for n,kind in enumerate(('status','link','prelink'),1):
            info['artifacts'][kind] = dict(id=n,name=f'opd2511-enforced-{kind}-1-2',
                                           digest='sha256:'+str(n)*64)
        for n,mode in enumerate(p.fi.ROLES,1):
            pre = mode == 'noctf'
            name = p.NATIVE if pre else p.fi.MACH
            row = report['links']['collection' if pre else mode]
            row[name] = dict(bytes=n, sha256=str(n)*64)
            row['prelink_encrypted_sha256' if pre else 'encrypted_sha256'] = str(n+3)*64
            info['products'][mode] = dict(**row[name], encrypted_sha256=str(n+3)*64)
        self.assertEqual(p._intake(info,report,'unit','2'*64)['attempt'], 2)
        for key,value in [('attempt',3), ('run_id',True), ('revision','old'), ('products',{}),
                          ('report_written',False), ('report_sha256','7'*64)]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                p._intake({**info,key:value},report,'unit','2'*64)
        mismatch = deepcopy(info)
        mismatch['products']['noctf'] = info['products']['standalone']
        with self.assertRaisesRegex(ValueError, 'product mismatch'):
            p._intake(mismatch,report,'unit','2'*64)


if __name__ == '__main__':
    unittest.main()
