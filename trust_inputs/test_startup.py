"""In-memory negative controls, using the original signed inputs only for identity."""
import copy
import json
from pathlib import Path
from unittest import TestCase, skipUnless

from . import startup as s
from . import lookups as lookup


class TestCallSites(TestCase):
    def test_relative_call(self):
        target = s.startup.relative_target
        self.assertEqual(target(bytes.fromhex('02000094'),0x400),0x408)
        self.assertEqual(target(bytes.fromhex('ffffff97'),0x400),0x3fc)
        for invalid in ('00000014','000000', '0100009400','1f2003d5'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                target(bytes.fromhex(invalid),0x400)

    def test_sequence_is_closed(self):
        stages = list(s.startup.ORDER)
        simple = [p for p in stages if p not in s.startup.ADDED]
        self.assertEqual(simple,s.startup.selected(stages))
        for i in range(len(stages)):
            for replacement in ([],[stages[i],stages[i]]):
                with self.subTest(stop=stages[i]),self.assertRaises(ValueError):
                    s.startup.selected(stages[:i]+replacement+stages[i+1:])
        for i in range(len(stages)-1):
            moved = stages.copy()
            moved[i:i+2] = reversed(moved[i:i+2])
            with self.subTest(stop=stages[i]),self.assertRaises(ValueError):
                s.startup.selected(moved)


@skipUnless((lookup.STARTUP_CAPTURE/'result.json').exists(), 'local M3 startup trace required')
class TestPinnedTrace(TestCase):
    @classmethod
    def setUpClass(cls):
        f = lookup.STARTUP_CAPTURE
        cls.doc = json.loads(s.read(f/'result.json',1<<20,lookup.STARTUP_TRACE))
        cls.raw = staticmethod(lambda n:s.read(f/n,8<<20,cls.doc['files'][n]))

    def test_receipt(self):
        got = s.review()
        self.assertFalse(got['el0_launchd_observed'])
        self.assertEqual(got['startup']['ring'],dict(before=9911,after=9983,at_panic=22593,
                        sha256='0007037c890fd99c3e9fd30392b4349ebac1764403c76ee986f4f986a52d4c28'))
        self.assertEqual(got['later']['replayed_snapshots'],18)
        self.assertEqual(got['later']['query_return_name'],'KERN_NOT_FOUND')
        self.assertEqual(got['startup']['property_status'],-1)

    def test_every_population_sample(self):
        for k in s.startup.ORDER[5:]:
            for field in ('runtime_bound','trust_cache_static_init','trust_cache_static_loaded',*s.COUNTS):
                d=copy.deepcopy(self.doc)
                row=d['startup_trace']['stops'][k]
                row[field]=1-int(row[field])
                with self.subTest(k=k,field=field),self.assertRaises(ValueError):
                    s.sequence(d)

    def test_entry_and_property_are_distinct(self):
        for stage,field,v in (('dt_entry','name','TrustCache'),('dt_property','name','RAMDisk'),
                              ('dt_entry_ret','w0',0xffffffff),('dt_property_ret','w0',1)):
            d=copy.deepcopy(self.doc)
            d['startup_trace']['stops'][stage][field]=v
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                s.sequence(d)

    def test_late_binding(self):
        for phase in ('init_fallback','_panic'):
            d=copy.deepcopy(self.doc)
            d['root_follow']['samples'][phase]['trust']['state']['num_static_trust_caches']=1
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                s.sequence(d)

    def test_same_session(self):
        def mixed(name):
            if name == 'qemu.adt':
                return (lookup.CAPTURE/name).read_bytes()
            return self.raw(name)
        with self.assertRaises(ValueError):
            s.guest(self.doc,mixed)

    def test_early_ring_bytes(self):
        def damaged(name):
            raw=self.raw(name)
            return raw[:-1]+bytes([raw[-1]^1]) if name=='static_ret-msgbuf.bin' else raw
        with self.assertRaises(ValueError):
            s.guest(self.doc,damaged)
