"""Static regression for the actual 52137415235 mapping. No guest or signing."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest

from . import measured as f
from . import measure_pair as m

SAMPLE = Path(__file__).parent/'receipts'/str(m.RUN)


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.initial = m.p._json(SAMPLE/'input.json', f.PROOFS['input.json'])
        cls.review = m.p._json(SAMPLE/'review.json', f.REVIEW)

    def test_pinned_review(self):
        m.validate(self.initial)
        f.scope(self.review)
        self.assertEqual(self.initial['inputs'], self.review['inputs'])
        self.assertEqual(self.initial['products'], self.review['products'])
        self.assertNotEqual(m.p.OLD_MAP, f.MAP)
        self.assertEqual(self.review['filesets']['apfs']['chain_slots'], 143515)
        self.assertEqual(self.review['filesets']['apfs']['split_records'], 444004)

    def test_intake_and_closure(self):
        for key, val in [('revision',m.p.OLD_REV),('native_sha256',m.p.OLD_MAP),
                         ('intake',dict(self.initial['intake'],attempt=True)),
                         ('status','OK'),('physical_handoff','OK'),('holds',[]),
                         ('native_failed',['error']),('user_space_authorized',True),
                         ('filesets',self.review['filesets']),('inputs',{})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.validate({**self.initial,key:val})
        for role in m.EXPECT:
            for field, value in [('missing_strong',1),('missing_strong',False),('strong_unique',0),
                                 ('version_edges',0),('undeclared_kpi_unique',0),
                                 ('undeclared_kpi_sha256',m.p.OLD_MAP),('closure',[])]:
                case = deepcopy(self.initial)
                case['inputs'][role][field] = value
                with self.subTest(role=role,field=field), self.assertRaises(ValueError):
                    m.validate(case)

    def test_layout_and_scope(self):
        for key, val in [('status','OK'),('holds',f.HOLDS[:-1]),('boot_demonstrated',True),
                         ('intake',dict(self.review['intake'],attempt=True)),
                         ('physical_handoff','GO'),('pid1','PASS'),('native_failed',['x']),
                         ('signature_validation','UNKNOWN'),('filesets',{})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.scope({**self.review,key:val})
        for role in m.EXPECT:
            for field, value in [('sha256',m.p.HISTORY[role][1]), ('mapping_sha256',m.p.OLD_MAP),
                                 ('bytes',0), ('registered_closure_exact',1), ('initial_values',[1,0,0]),
                                 ('initial_values',[True,True,True]),('failed',['policy']),('static_match',False)]:
                case = deepcopy(self.review)
                row = case['filesets'][role]
                (row if field in row else row['kernel_policy'])[field] = value
                with self.subTest(role=role,field=field), self.assertRaises(ValueError):
                    f.scope(case)

    def test_private_staging(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d/'redirected').symlink_to(d)
            for target in [d/'redirected',Path('.'),d/'..',m.p.ROOT]:
                with self.assertRaises(ValueError):
                    m.evaluate(target,{},None,None)
            d.chmod(0o755)
            with self.assertRaises(ValueError):
                m.evaluate(d,{},None,None)

    def test_closed_arguments(self):
        for role, providers in m.p.ROOTS.items():
            args = m.command(role, Path('/example'), '0x0')
            self.assertEqual([args[i+1] for i,k in enumerate(args) if k == '--root'], list(providers))
            self.assertEqual(args.count('--early-security-init'),1)
            self.assertFalse(any('stub' in str(arg) or 'allow-missing' in str(arg) for arg in args))
            self.assertIn('4096',args)

    def test_incomplete_or_redirected_output(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d/'test').write_bytes(b'unit')
            (d/'kernel.macho').symlink_to(d/'test')
            row = dict(inputs=dict(native_sha256=m.NOCTF,kernelcache_sha256=m.p.sec.KC_SHA,entry=m.p.cc.KERNEL),
                       candidate_written=True, mapping_complete=True, runtime_qualified=False,
                       loadable=False, allow_missing=False, missing={}, stubbed={}, stub_symbol=None)
            for k,v in [('mapping_complete', False),('candidate_written',0),('allow_missing',True),
                        ('loadable',True),('stubbed',{'a':[1]}),('stub_symbol','x'),('missing',{'a':[1]}),
                        ('runtime_qualified',True),('inputs',{})]:
                with self.subTest(field=k), self.assertRaisesRegex(ValueError,'incomplete|wrong emitter'):
                    m.summarize(d, {**row,k:v},self.initial,'pair',{})
            with self.assertRaisesRegex(ValueError,'redirected'):
                m.summarize(d,row,self.initial,'pair',{})
            with self.assertRaises(ValueError):
                f.provenance(d/'kernel.macho', b'unit')


@unittest.skipUnless('OPD_ENFORCED_MAPPING' in os.environ,'set OPD_ENFORCED_MAPPING to the two private layouts')
class Private(unittest.TestCase):
    def test_local_specimens(self):
        root = Path(os.environ['OPD_ENFORCED_MAPPING']).absolute()
        kernel = root/'apfs/kernel.macho'
        data = kernel.read_bytes()
        proof = f.provenance(kernel,data)
        self.assertEqual(proof['static_holds'],f.HOLDS)
        self.assertEqual(proof['physical_handoff'],'HOLD')
        with self.assertRaises(ValueError):
            f.provenance(root/'pair/kernel.macho',data)
        with self.assertRaises(ValueError):
            f.provenance(kernel,data[:-1])
        row = m.p._json(root/'input.json')
        pair = m.p._json(root/'pair/kernel.json')
        for role in m.EXPECT:
            d = root/role
            record = m.p._json(d/'kernel.json')
            self.assertEqual(m.summarize(d,record,row,role,pair),m.p._json(d/'summary.json'))
            for key,value in [('candidate_sha256',m.p.OLD_MAP),('closure',[]),('candidate_bytes',1)]:
                with self.subTest(role=role,field=key), self.assertRaises(ValueError):
                    m.summarize(d,{**record,key:value},row,role,pair)
