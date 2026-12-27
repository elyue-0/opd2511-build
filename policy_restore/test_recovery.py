"""Negative controls over the actual strict recovery capture, never a guest."""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

from pid1_trace import reason
from platform_lab import loader_trace, policy_sample
from platform_lab.startup_trace import ORDER, selected
from . import recovery as r


class Sequence(unittest.TestCase):
    def test_never_confuse_early_and_historical(self):
        extended = list(policy_sample.order(ORDER))
        self.assertEqual(selected(extended,True),selected(ORDER))
        for stages, measured in [(extended,False),(ORDER,True),
                                 (extended[:6]+extended[5:],True),(extended[::-1],True)]:
            with self.assertRaises(ValueError):
                selected(stages,measured)

    def test_code_profile(self):
        self.assertNotEqual(reason.STRICT.resume, reason.HISTORY.resume)
        self.assertNotEqual(reason.STRICT.code, reason.HISTORY.code)
        for site in (reason.HISTORY,reason.STRICT):
            with self.assertRaises(ValueError):
                reason.verify_code(bytes(72),reason.FMT,site)


class RecoveryChecks:

    @classmethod
    def setUpClass(cls):
        cls.folder = Path(os.environ[cls.variable])/cls.capture
        cls.doc = r.f.m.p._json(cls.folder/'result.json', cls.pin)
        cls.samples = r.scope(cls.doc, cls.profile)

    def test_original_records(self):
        index = r.review(self.folder, self.profile)
        self.assertEqual(index['result_sha256'], self.pin)
        self.assertEqual(index['run_id'], self.profile.build.run)
        self.assertEqual(index['kernel_sha256'], self.profile.apfs)
        self.assertEqual((index['policy_samples'],index['policy_words']),(28,84))
        self.assertEqual(index['reason']['code'],1)
        self.assertIsNone(index['exec_errno_observed'])
        self.assertEqual(index['loader_returns'],dict.fromkeys(
            ('_load_machfile','_parse_machfile','_load_code_signature'),4))
        self.assertEqual(index['pid1'],'HOLD')
        published = r.ROOT/'policy_restore/observations'/f'{self.profile.build.run}-recovery.json'
        self.assertTrue(r.same(index, r.f.m.p._json(published)))
        with self.assertRaises(ValueError):
            r.review(self.folder.parent/'test-vh31_rc_')

    def test_cross_build_calls(self):
        other = r.f.ORIGINAL if self.profile is r.f.DELAYED else r.f.DELAYED
        with self.assertRaises(ValueError):
            r.review(self.folder, other)
        with self.assertRaises(ValueError):
            r.scope(self.doc, other)
        pcs = loader_trace.ORIGINAL_CALLERS if other is r.f.ORIGINAL else loader_trace.COLD_CALLERS
        for stage, pc in zip(loader_trace.CALLS, pcs, strict=True):
            self.reject(('root_follow/samples/'+stage+'/trust/loader/caller', hex(pc)))
        self.reject(('strict_measurement/run_id', other.build.run), ('kernel_sha256', other.apfs),
                    ('strict_measurement/review_sha256', other.proofs['review.json']))

    def test_recorded_task_route(self):
        from offline.vm_aperture import measured_task_stages
        steps = measured_task_stages(self.doc)
        self.assertEqual(len(steps), 23)
        self.assertEqual(steps[4:], loader_trace.EXPECTED)
        for tag in ("init_load", "tc_signature", "tc_reason_ret"):
            doc = deepcopy(self.doc)
            seq = doc["root_follow"]["stages"]
            pos = seq.index(tag)
            seq[pos:pos+2] = seq[pos:pos+2][::-1]
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                measured_task_stages(doc)

    def reject(self,*cases):
        for path,value in cases:
            x = deepcopy(self.doc)
            parts = path.split('/')
            node = x
            for key in parts[:-1]:
                node = node[key]
            self.assertIn(parts[-1],node)
            node[parts[-1]] = value
            with self.subTest(path=path,value=value), self.assertRaises(ValueError):
                r.scope(x)

    def test_scope(self):
        self.reject(('kernel_sha256',r.f.m.p.HISTORY['apfs'][1]),
                    ('physical_handoff','GO'),('boot_demonstrated',True),('ebs_status','0x1'),
                    ('strict_measurement/static_holds',[]),('ram_fixture/window',1<<28),
                    ('ram_fixture/host_backing',True),('ram_fixture/sha256',r.f.APFS),
                    ('startup_trace/supplied_cache',True),('startup_trace/device_tree_changed',True),
                    ('root_follow/stop','init_fallback_ret'),('root_follow/root_mounted',False),
                    ('root_follow/trust_trace/el0_observed',True))

    def test_early_and_late_policy(self):
        key = 'cs_process_enforcement_enable'
        for stage in self.samples:
            prefix = ('startup_trace/stops/'+stage if stage in policy_sample.PRE_BSD else
                      'root_follow/samples/'+stage+'/trust')
            self.reject((prefix+'/policy/'+key,0),(prefix+'/policy/'+key,True))
        s = 'startup_trace/stops/'
        self.reject((s+'dt_property_ret/w0',0),(s+'static_begin/trust_cache_static_init',1),
                    (s+'static_ret/num_loadable_trust_caches',1),(s+'dt_entry/name','other'),
                    (s+'cs_resume/same_sp',False))
        self.assertEqual(r.scope(self.doc),self.samples)

    def test_not_a_different_denial(self):
        a = 'root_follow/samples/'
        self.reject((a+'init_fallback/init/path','/usr/lib/dyld'),
                    (a+'md_mount_ret/md/w0',1),(a+'init_devfs_ret/init/w0',2),
                    (a+'tc_query_00/trust/cdhash','00'*20),
                    (a+'tc_query_02_ret/trust/w0',0),(a+'tc_query_01/trust/query_type',1),
                    (a+'tc_mac_00_ret/trust/w0',0),(a+'tc_reason/trust/loader/code',8),
                    (a+'tc_reason/trust/loader/caller','0xfffffff00be9fa1c'),
                    (a+'tc_signal/trust/loader/signal',1),(a+'_panic/trust/reason/code',8),
                    (a+'_panic/trust/state/trust_cache_static_loaded',1),
                    (a+'_panic/trust/calls',dict(mac=2,query=6)))
        for stage in ('tc_signature_ret','tc_parse_ret','tc_load_ret'):
            self.reject((a+stage+'/trust/loader/w0',2),(a+stage+'/trust/loader/same_sp',False))
        self.reject(('root_follow/stages',self.doc['root_follow']['stages'][:-1]))

    def test_panic_fields(self):
        from pid1_trace.test_reason import Reads
        def raw(name):
            return r.checked(self.folder/name,self.doc['files'][name])
        items = json.loads(raw('_panic-translations.json'))['reads']
        fields = {k:v for k,v in items.items() if k.startswith('pid1.')}
        regs = {k:int(v,16) for k,v in json.loads(raw('_panic.json')).items()}
        symbols = {'_panic':int(json.loads(raw('symbols.json'))['_panic'],16)}
        def observe(site=self.site,mutation=None):
            mem = Reads(fields,mutation or {})
            why = reason.observe(mem,regs,symbols,site)
            self.assertFalse(mem.fields)
            other = reason.from_hmp(raw('_panic.txt').decode(),regs,symbols,site)
            self.assertEqual({**why,'evidence':other['evidence']},other)
            return why
        self.assertEqual(observe(),self.samples['_panic']['reason'])
        with self.assertRaises(ValueError):
            observe(reason.HISTORY)
        for name in ('callsite','format','namespace','code','arguments'):
            with self.subTest(field=name), self.assertRaises(ValueError):
                observe(mutation={'pid1.'+name:0})

    def test_loader_program_order(self):
        # Reject missing, duplicate or reordered real event names.
        for case in (loader_trace.EXPECTED[1:],('init_fallback','tc_dylinker'),
                     ('init_fallback','tc_load','tc_load')):
            stages = list(self.doc['root_follow']['stages'])
            stages = stages[:stages.index('init_fallback')]+list(case)
            with self.assertRaises(ValueError):
                loader_trace.verify(self.doc['root_follow']['samples'], stages,
                                    cold_stacks=self.profile is r.f.DELAYED)


@unittest.skipUnless('OPD_MEASURED_CHAIN' in os.environ, 'provide the original capture root')
class Recovery(RecoveryChecks, unittest.TestCase):
    variable = 'OPD_MEASURED_CHAIN'
    profile, capture, pin, site = r.f.ORIGINAL, r.CAPTURE, r.RESULT, reason.STRICT


@unittest.skipUnless('OPD_DELAYED_CHAIN' in os.environ, 'provide the delayed capture root')
class DelayedRecovery(RecoveryChecks, unittest.TestCase):
    variable = 'OPD_DELAYED_CHAIN'
    profile, capture, pin, site = r.f.DELAYED, r.COLD_CAPTURE, r.COLD_RESULT, reason.DELAYED
