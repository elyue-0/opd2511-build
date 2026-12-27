"""In-memory controls for the pinned recovery metadata and EL1 log intervals."""
from copy import deepcopy
import json
import plistlib
import unittest

from offline.root_contract import pid1 as p


class Intervals(unittest.TestCase):
    def test_no_missing_wrapped_or_truncated_interval(self):
        prior = (20000,b"A"*16384)
        current = (20003,b"A"*16381+b"BCD")
        self.assertEqual(p.appended(prior,current),"BCD")
        for wrong in ((20000,current[1]),(19999,current[1]),(20003,current[1][1:]),
                      (20003,b"X"+current[1][1:]),(36384,current[1])):
            with self.assertRaisesRegex(ValueError,"continuously overlap"):
                p.appended(prior,wrong)


@unittest.skipUnless((p.inputs.APPLE/"BuildManifest.plist").is_file(),"local build manifest unavailable")
class OriginalRoles(unittest.TestCase):
    def test_real_erase_update_and_ambiguous_identities(self):
        doc = plistlib.loads(p.inputs.regular(p.inputs.APPLE/"BuildManifest.plist",48<<20))
        roles = p.identity(doc)
        erase, = [r for r in doc["BuildIdentities"] if r["Manifest"] is roles]
        update, = [r for r in doc["BuildIdentities"] if r["Info"]["DeviceClass"]=="k114cap"
                   and r["Info"]["RestoreBehavior"]=="Update"]
        for wrong in ([update],[erase,erase],[]):
            with self.assertRaisesRegex(ValueError,"identity"):
                p.identity(doc | {"BuildIdentities":wrong})
        for name in ("RestoreRamDisk","RestoreTrustCache"):
            other = roles | {name:update["Manifest"][name]}
            with self.assertRaisesRegex(ValueError,"recovery companion"):
                p.identity(doc | {"BuildIdentities":[erase | {"Manifest":other}]})
        for name in p.ROLES:
            missing = {k:v for k,v in roles.items() if k!=name}
            with self.assertRaisesRegex(ValueError,"missing manifest role"):
                p.identity(doc | {"BuildIdentities":[erase | {"Manifest":missing}]})


PROFILES = ("enotsup","native19","scaled24")


@unittest.skipUnless(all((p.ROOT/"chain"/p.ORIGINALS[k][0]/"result.json").is_file() for k in PROFILES),
                     "private ArmVirt records unavailable")
class Captures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        name,digest,stop = p.ORIGINALS["native19"]
        folder = p.ROOT/"chain"/name
        cls.obs = p.Overlay(p.originals(folder,digest,stop),stop)
        cls.files = {}
        for stage in cls.obs.stages[-3:]:
            for suffix in (".json","-translations.json","-msgbuf.bin","-ramlog.json"):
                key = stage+suffix
                cls.files[key] = (folder/key).read_bytes()
        cls.symbols = json.loads((folder/"symbols.json").read_bytes())
        cls.regs,cls.logs = zip(*(p.snapshot(s,cls.files.__getitem__,cls.symbols)
                                  for s in cls.obs.stages[-3:]))
        cls.ret = cls.obs.rows["init_fallback"]["init"]["return_pc"]

    def test_originals_and_control(self):
        for name in PROFILES:
            row = p.trace(name)
            self.assertEqual(row["attempt_bytes"],68)
            self.assertEqual(row["observed_memory_map"],["RAMDisk"])
            self.assertEqual(row["terminal"],p.ORIGINALS[name][2])
            self.assertEqual(row["terminal_el"],1)
            self.assertFalse(row["exec_success_observed"] or row["el0_observed"])
            self.assertEqual((row["outcome_bytes"],row["pid1_errors"],row["unregistered_type4_errors"]),
                             (304,0,2) if name=="enotsup" else (1658,2,0))

    def test_stale_denials_must_not_be_reused(self):
        # All prior rejection lines remain visible in the static terminal
        # tail. Only the newly appended bytes may be used for this call.
        (cursor,final) = self.logs[-1]
        attempt = p.appended(*self.logs[:2]).encode()
        delta = b"unrelated log\n"
        first = (cursor,final)
        second = (cursor+len(attempt),final[len(attempt):]+attempt)
        third = (second[0]+len(delta),second[1][len(delta):]+delta)
        self.assertEqual(third[1].count(p.ERROR.encode()),2)
        with self.assertRaisesRegex(ValueError,"fresh PID 1"):
            p.interval((first,second,third),self.obs.rows,True)

    def test_wrong_entry_order_and_terminal_context(self):
        for i,k,v in ((0,"x0","0x0"),(1,"sp","0x0"),(1,"x30","0x0"),
                      (1,"TTBR0_EL1","0x0"),(2,"cpsr","0x0"),(2,"pc",self.ret)):
            regs = deepcopy(self.regs)
            regs[i][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                p.context(regs,self.ret,"_panic",self.symbols["_panic"])
        with self.assertRaisesRegex(ValueError,"overlap"):
            p.interval(self.logs[::-1],self.obs.rows,True)

    def test_mixed_logs_and_registers(self):
        key = "init_fallback"
        for suffix in ("-ramlog.json","-translations.json",".json","-msgbuf.bin"):
            wrong = self.files | {key+suffix:self.files["init_path_ret"+suffix]}
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):
                p.snapshot(key,wrong.__getitem__,self.symbols)


if __name__ == "__main__":
    unittest.main()
