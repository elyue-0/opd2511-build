"""Host-only CPU controls. No guest or PE is modified."""
import unittest

from entry_cpu import profile as p


def sample():
    rows = []
    for i in range(8):
        rows.append(f"""processor: {i}
Features: fp paca pacg bti
CPU implementer: 0x51
CPU architecture: 8
CPU variant: {2+(i>=6)}
CPU part: 0x002
CPU revision: 1""")
    return ("\n\n".join(rows)+"\n").encode("ascii")


class Profile(unittest.TestCase):
    def test_sealed(self):
        result = p.review()
        self.assertEqual(result["physical_handoff"], "HOLD")
        self.assertEqual(result["android"],p.android(sample(),p.DIRECT["MIDR_EL1"]))
        self.assertFalse(result["shared_arch"]["mmfr3_direct_sample"])
        self.assertFalse(result["third_optical"]["xnu_tested"])
        self.assertEqual(len(result["shared_arch"]["board_images"]),3)

    def test_mask(self):
        # Linux's architecture label cannot fill the missing MIDR nibble.
        report = p.android(sample(),p.DIRECT["MIDR_EL1"])
        self.assertEqual(report["midr_known_mask"],"0xfff0ffff")
        self.assertEqual(report,p.android(sample(),0x51200021))
        self.assertEqual(report,p.android(sample().replace(b"architecture: 8",b"architecture: 9"),
                                          0x512f0021))
        first,second = report["models"]
        self.assertTrue(first["consistent_with_b8_midr"])
        self.assertFalse(second["consistent_with_b8_midr"])
        self.assertEqual(second["processors"],[6,7])
        with self.assertRaisesRegex(ValueError,"matching Android"):
            p.android(sample(),0x000f0510)

    def test_mislabelled(self):
        for old,new in ((b"paca ",b""),(b"pacg",b"paca"),(b"bti",b"fp"),
                        (b"processor: 1",b"processor: 0"),(b"variant: 3",b"variant: 2"),
                        (b"variant: 2",b"variant: 18"),(b"revision: 1",b"revision: -1"),
                        (b"part: 0x002",b"part: 0x003"),(b"CPU revision: 1",b""),
                        (b"revision: 1",b"revision: 1\nCPU revision: 1")):
            with self.subTest(old=old,new=new), self.assertRaises(ValueError):
                p.android(sample().replace(old,new,1),p.DIRECT["MIDR_EL1"])

    def test_register_provenance(self):
        reg = {k:hex(v) for k,v in p.DIRECT.items()}
        prior = p.records.third_observation()
        for key,value in p.DIRECT.items():
            with self.subTest(key=key), self.assertRaisesRegex(ValueError,"B8 entry profile"):
                p.correlate(reg|{key:hex(value^1)},prior,sample())
        with self.assertRaisesRegex(ValueError,"new register"):
            p.correlate(reg|{"ID_AA64MMFR3_EL1":hex(p.MMFR3_REQUIRED)},prior,sample())
        for bad in ({"xnu_tested":True},{"fixed_center":False},{"label":"0xd6681808"}):
            with self.assertRaisesRegex(ValueError,"observation scope"):
                p.correlate(reg,prior|bad,sample())

    def test_predicate_and_failure(self):
        path,h = p.IMAGES["0xd68e303d"]
        ins,text = p.a.paths.disassemble(p.records.sealed(path,h))
        body = p.guard(ins,text)
        self.assertEqual(p.a.sha(body),p.ARCH)
        for pc in range(0x1000,0x1090,4):
            with self.subTest(pc=hex(pc)),self.assertRaises(ValueError):
                p.guard(ins|{pc:"nop"},text)
        for offset in range(0,len(body),4):
            other = bytearray(text)
            other[0x668+offset] ^= 1
            with self.subTest(offset=offset),self.assertRaisesRegex(ValueError,"Arch"):
                p.guard(ins,other)
        for pc,op in ((0x1048,"tbz w8, #0x0, 0x106c"),(0x1738,"ccmp x9, x8, #0x4, eq"),
                      (0x173c,"b.eq 0x1768"),(0x1768,"mov w8, #0x1")):
            with self.subTest(pc=pc),self.assertRaises(ValueError):
                p.guard(ins|{pc:op},text)


if __name__=="__main__":
    unittest.main()
