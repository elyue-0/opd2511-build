"""Regression using pinned inputs. Mutations only affect local Python objects."""
from copy import deepcopy
import unittest

from . import coverage as c


class Coverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stock = c.p._image(c.p.STOCK,c.p.sec.KC_SHA,12)
        cls.meta = c.p._metadata(stock)
        cls.chosen = c.p.sec.closure(cls.meta,c.p.ROOTS['apfs'])
        new = c.p._image(c.CASE/'kernel.macho',c.CANDIDATE,12)
        cls.emitted = c.p._metadata(new)
        cls.members = c._images(new,new.files)
        cls.owner = staticmethod(c.p.cc.spans(cls.members)[1])
        folder = c.ROOT.parent/'build-ci/chain'/('test-'+c.NEW_TRACE)
        row = c.p._json(folder/'result.json',c.TRACES[c.NEW_TRACE])
        cls.advance = row['advance']
        cls.regs = {s:c.p._json(folder/(s+'.json'),row['files'][s+'.json']) for s in c.EARLY}

    def test_full_replay_remains_hold(self):
        result = c.audit()
        self.assertEqual(result['status'],'HOLD')
        self.assertEqual(result['normalized_slots'],38)
        self.assertEqual(result['catalogue']['retained'],17)
        self.assertEqual(result['stock_personalities'],1518)
        self.assertEqual(sum(t['interface_samples_replayed'] for t in result['traces'].values()),24)
        self.assertEqual(result['traces'][c.NEW_TRACE]['recorded_order'],c.EARLY)
        self.assertEqual(result['traces'][c.STRICT_TRACE]['recorded_order'],c.PANIC)
        self.assertFalse(result['boot_demonstrated'])
        self.assertFalse(result['isolated_causal_comparison'])
        self.assertFalse(result['user_space_authorized'])

    def test_missing_apple_image4_not_equivalent(self):
        changed = deepcopy(self.emitted)
        del changed[c.APPLE]['IOKitPersonalities']
        changed[c.I4]['IOKitPersonalities'] = self.meta[c.I4]['IOKitPersonalities']
        with self.assertRaisesRegex(ValueError,'catalogue'):
            c._declarations(self.meta,changed,self.chosen)

    def test_same_provider_cannot_substitute_client(self):
        changed = deepcopy(self.emitted)
        changed[c.APPLE]['IOKitPersonalities']['AppleImage4']['IOUserClientClass'] = 'Image4UserClient'
        with self.assertRaisesRegex(ValueError,'catalogue'):
            c._declarations(self.meta,changed,self.chosen)

    def test_earlier_initializer_not_inferred_from_personality(self):
        changed = deepcopy(self.emitted)
        del changed[c.AMFI]['_NativePrelinkEarlySecurityInit']
        with self.assertRaisesRegex(ValueError,'initializer'):
            c._declarations(self.meta,changed,self.chosen)

    def test_policy_cohorts_not_interchangeable(self):
        with self.assertRaisesRegex(ValueError,'cohort'):
            c._defaults(self.members[c.KERNEL],legacy=True)

    def test_stage_order_matters(self):
        changed = deepcopy(self.advance)
        stages = changed['stages']
        a,b = stages.index(c.TRUST),stages.index('_StartIOKitMatching')
        stages[a],stages[b] = stages[b],stages[a]
        with self.assertRaisesRegex(ValueError,'checkpoint'):
            c._stages(changed,c.EARLY)

    def test_each_interface_observation_required(self):
        changed = deepcopy(self.advance)
        del changed['interfaces']['_bsd_init']['_img4if']
        with self.assertRaisesRegex(ValueError,'interface'):
            c._stages(changed,c.EARLY)

    def test_caller_ownership_not_interchangeable(self):
        regs = deepcopy(self.regs)
        regs[c.REGISTER[c.APPLE][0]]['x30'] = regs[c.REGISTER[c.AMFI][0]]['x30']
        with self.assertRaisesRegex(ValueError,'provenance'):
            c._ownership(regs,self.advance['interfaces'][c.TRUST],self.owner)

    def test_img4if_must_be_apple_image4_argument(self):
        pointers = dict(self.advance['interfaces'][c.TRUST])
        pointers['_img4if'] = pointers['_amfi']
        with self.assertRaisesRegex(ValueError,'residence'):
            c._ownership(self.regs,pointers,self.owner)

    def test_old_evidence_cannot_be_attached_to_new_kernel(self):
        with self.assertRaisesRegex(ValueError,'checkpoint PC'):
            c._trace('6_b7wuta',self.members)


if __name__ == '__main__':
    unittest.main()
