"""Require independent pins and test each early clock and DRAM observation."""
from copy import deepcopy
import os
from pathlib import Path
from struct import pack
import unittest

from build_replay.intake import delayed, platform
from . import cold_inputs as c

OLD = {
    'control': '3ca22cbbbd59dedc266ed497876908f85a8c59774a6f252377b9fc2976ce183c',
    'optional': 'b6d302ee74f30f4afb29512a0e33ae575dbcef98e08cf224efc1fd4452b4ab63',
}
KERNEL = '25823ff329c2b112811f044e6c437ed876562373fc3d4cfaeb82449391726c78'


class Inputs(unittest.TestCase):
    def test_variants(self):
        trees = {name: c.audit.parse_adt(c.adt(name)[1]) for name in c.SCENARIOS}
        ref = trees['control']
        for key, value in [('bus-frequency', 24_000_000), ('clock-frequency', 1_000_000_000)]:
            self.assertEqual(ref[c.CPU].pop(key), pack('<I', value))
        self.assertEqual(ref, trees['optional'])
        for name in c.REJECT:
            test = deepcopy(ref)
            if name == 'counter-mismatch':
                test[c.CPU]['timebase-frequency'] = pack('<I', 24_000_000)
            else:
                key = name.removesuffix('-short')
                test['/chosen'][key] = ref['/chosen'][key][:4]
            self.assertEqual(trees[name], test)
        with self.assertRaisesRegex(ValueError, 'unknown clock case'):
            c.adt('other')

    def test_old_and_new(self):
        self.assertEqual(c.expected('control', False), c.expected('control', True))
        old, new = (c.expected('optional', flag) for flag in (False, True))
        self.assertEqual(len(new), 27)
        self.assertEqual([i for i in range(27) if old[i] != new[i]], [6, 7, 8])
        self.assertEqual(old[5:9], (0, 2, 1, 0))
        self.assertEqual(new[5:9], (0, 1, 0, 1))
        self.assertEqual(new[12:18], (0,)*6)
        for name in c.REJECT:
            with self.assertRaisesRegex(ValueError, 'successful clock'):
                c.expected(name, True)


def replay(test, folder, pin, args):
    row = c.files.document(c.sealed(folder/'record.json', pin))
    rows = c.files.document(c.sealed(folder/'samples.json', row['samples_sha256']))
    c.t.sparse.budget_check(row['budget'])
    test.assertEqual(row['qemu_sha256'], c.t.QEMU_SHA)
    setup = c.prepare(*args)
    trace = c.Trace(folder, rows)
    result = c.observe(trace, setup)
    test.assertTrue(c.strict_equal(result, row['result']) and c.strict_equal(trace.rows, rows))
    return setup, rows, result


def check_readings(test, folder, setup, rows):
    syms = setup[4].symbols
    for stage, register in (('entry', 'x0'), ('before_tcr', 'x1'), ('after_tcr', 'x25'),
                            ('arm_init_target', 'VBAR'), ('_SecureDTInit', 'x1'),
                            ('_pe_identify_machine', 'x30'), ('pe_return', 'CNTFRQ_EL0'),
                            ('_arm_vm_init', 'sp'), ('vm_return', 'TTBR1_EL1')):
        changed = deepcopy(rows)
        changed[stage][register] = hex(int(rows[stage][register], 16) ^ 4)
        with test.subTest(stage=stage, register=register), test.assertRaises(ValueError):
            c.observe(c.Trace(folder, changed), setup)
    for stage in ('pe_return', '_arm_vm_init', 'vm_return'):
        names = ['_gPEClockFrequencyInfo', '_ml_timebase_scale_num', '_ml_timebase_scale_den']
        if stage != 'pe_return':
            names.extend(['_gDramBase', '_gDramSize', '_pmap_first_pnum'])
        for name in names:
            key, = (x for x in rows[stage] if x.startswith(f'rsp.{syms[name]:x}.'))
            raw = bytearray.fromhex(rows[stage][key])
            for offset in range(0, len(raw), 8):
                changed = deepcopy(rows)
                raw[offset] ^= 1
                changed[stage][key] = raw.hex()
                raw[offset] ^= 1
                with test.subTest(stage=stage, name=name, offset=offset), test.assertRaises(ValueError):
                    c.observe(c.Trace(folder, changed), setup)


@unittest.skipUnless('OPD_CLOCK_RUNS' in os.environ and 'OPD_DELAYED_KERNEL' in os.environ,
                     'requires the two original cold clock observations')
class Delayed(unittest.TestCase):
    def test_observations(self):
        root = Path(os.environ['OPD_CLOCK_RUNS'])
        kernel = Path(os.environ['OPD_DELAYED_KERNEL'])
        for case, pin in OLD.items():
            folder = root/('delayed-'+case)
            args = (kernel, KERNEL, delayed.RECEIPTS/'result.json', delayed.REPORT, delayed.REV, case, False)
            setup, rows, result = replay(self, folder, pin, args)
            self.assertEqual(result['stops'], 13)
            self.assertEqual(result['denominator_valid'], case == 'control')
            check_readings(self, folder, setup, rows)


PLATFORM = {
    'control':'26f734b6249be9c4f853be18f3b701a65ab513904ac99913ecf3d7797ddc0b32',
    'optional':'7e458b64de9d95dab3c9b5e40e86ba93670d7489e27fa84ffd67279c59f0d73b',
    'counter-mismatch':'9290db244fada8f3917e6aa41b659b02660e3c62d47b1c996d2be32cf11b03e3',
    'dram-base-short':'9c62bd36eea2af5ca3803d9ce23382b9bd359466743c80523668ed8f64d62ff1',
    'dram-size-short':'8b29bd517fa1df644a00a87a4e3d4e6fb058dc47355f0f02ca9daed0ad923629',
}
STANDALONE = 'b67e2a5db981be0738a67d7db7f70201c5d1abba2c3a20a6634766e6d96a635d'


@unittest.skipUnless(all(name in os.environ for name in
                         ('OPD_CLOCK_RUNS', 'OPD_PLATFORM_RUNS', 'OPD_PLATFORM_KERNEL')),
                     'requires archived samples for both profiles and the platform kernel')
class Platform(unittest.TestCase):
    def test_five_observations(self):
        root = Path(os.environ['OPD_PLATFORM_RUNS'])
        kernel = Path(os.environ['OPD_PLATFORM_KERNEL'])
        pin = platform.PIN
        for case, digest in PLATFORM.items():
            folder = root/('platform-'+case)
            args = (kernel, STANDALONE, platform.RECEIPTS/'result.json', pin.report_sha256, pin.revision, case, True)
            setup, rows, result = replay(self, folder, digest, args)
            self.assertEqual(result['cntfrq_pc'], '0xfffffff007b83954')
            self.assertEqual(int(rows['counter_read']['x8'], 16), c.FREQ)
            missing = deepcopy(rows)
            del missing['counter_read']['x8']
            with self.assertRaisesRegex(ValueError, 'missing recorded observation'):
                c.observe(c.Trace(folder, missing), setup)
            for stage, register in (('cntfrq', 'pc'), ('counter_read', 'x8')):
                changed = deepcopy(rows)
                changed[stage][register] = hex(int(rows[stage][register], 16) ^ 4)
                with self.assertRaises(ValueError):
                    c.observe(c.Trace(folder, changed), setup)
            if case in c.POSITIVE:
                original = Path(os.environ['OPD_CLOCK_RUNS'])/('delayed-'+case)/'record.json'
                old = c.files.document(c.sealed(original, OLD[case]))['result']
                self.assertTrue(result['denominator_valid'])
                self.assertEqual(result['stops'], 15)
                for key in ('adt_sha256', 'boot_sha256', 'entry', 'load_pa', 'dram', 'stable_samples'):
                    self.assertEqual(old[key], result[key])
                self.assertEqual([i for i in range(27) if old['fields'][i] != result['fields'][i]],
                                 [] if case == 'control' else [6, 7, 8])
                self.assertEqual(result['transitions']['vm_return_pc'], '0xfffffff007c2ad50')
                check_readings(self, folder, setup, rows)
            else:
                self.assertNotIn('_arm_vm_init', rows)
                self.assertNotIn('vm_return', rows)
                self.assertEqual('pe_return' in rows, case != 'counter-mismatch')
                self.assertEqual(result['stops'], 11 if case == 'counter-mismatch' else 14)
                self.assertEqual(result['rejected_at']['line'], (137, 574, 579)[c.REJECT.index(case)])
                panic = rows['input_rejected']
                for key in [k for k in panic if k.startswith('rsp.')]:
                    bad = deepcopy(rows)
                    data = bytearray.fromhex(panic[key])
                    data[0] ^= 1
                    bad['input_rejected'][key] = data.hex()
                    with self.subTest(case=case, key=key), self.assertRaises(ValueError) as cm:
                        c.observe(c.Trace(folder, bad), setup)
                    self.assertNotIn('missing recorded observation', str(cm.exception))


if __name__ == '__main__':
    unittest.main()
