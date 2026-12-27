"""Controls for register provenance and absent direct mount-object evidence."""
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from . import mount_sample as m

MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")
CAPTURES = os.environ.get("OPD_ROOT_PATH_CAPTURES")
RECEIPT = "48b736064a83e8532a224c7300c90480c55ee6f7db0c32e3dabeffaeac5c01c0"
SYMS = dict(_bsd_init=0xfffffff00be6be00, _VFS_ROOT=0xfffffff00bc02140,
            _mountlist=0xfffffff00c94aad8, _vfs_context_kernel=0xfffffff00bc03ec4,
            _vfs_context0=0xfffffff007e15870)


class Controls(unittest.TestCase):
    def test_entire_leaf_and_callsite_are_required(self):
        m.check_flow(m.CALLER, m.CONTEXT, SYMS)
        for which, original in enumerate((m.CALLER, m.CONTEXT)):
            for index in range(len(original)):
                seq = [m.CALLER, m.CONTEXT]
                seq[which] = original[:index] + (original[index] ^ 1,) + original[index+1:]
                with self.subTest(sequence=which, index=index), self.assertRaisesRegex(ValueError, "W8"):
                    m.check_flow(*seq, SYMS)

    def test_wrong_symbol_binding(self):
        for key in SYMS:
            broken = dict(SYMS)
            broken[key] += 4
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.check_flow(m.CALLER, m.CONTEXT, broken)

    def test_independent_bits(self):
        writable = m.decode_flags(0x40004004)
        self.assertFalse(writable["bits"]["MNT_RDONLY"])
        self.assertTrue(writable["bits"]["MNT_NOEXEC"])
        self.assertTrue(writable["bits"]["MNT_SNAPSHOT"])
        partial = m.decode_flags(0x4003)
        self.assertTrue(partial["bits"]["MNT_RDONLY"])
        self.assertFalse(partial["bits"]["MNT_SNAPSHOT"])
        self.assertEqual(partial["other_bits"], "0x2")
        for bad in (1, -1, 1 << 32 | 0x4001):
            with self.assertRaises(ValueError):
                m.decode_flags(bad)

    def test_only_explicit_contiguous_kernel_bytes(self):
        base = 0xffffff8000000ffc
        row = dict(raw=bytes(8).hex(), sha256=sha256(bytes(8)).hexdigest(),
                   pages=[dict(va=hex(base), size=4), dict(va=hex(base+4), size=4)])
        self.assertEqual(m.extent(row), (base, base+8))
        for pages in ([], [dict(va="0x4000", size=8)], [dict(va=hex(base), size=8)],
                      [row["pages"][0], dict(va=hex(base+5), size=4)],
                      [dict(va="0xffffffffffffffff", size=8)]):
            with self.subTest(pages=pages), self.assertRaises(ValueError):
                m.extent(dict(row, pages=pages))
        for change in (dict(raw="00"), dict(sha256="0"*64)):
            with self.assertRaisesRegex(ValueError, "contents"):
                m.extent(dict(row, **change))

    def test_only_coherent_hmp_registers(self):
        sp, head = 0xffffff8000100000, 0xffffff8000200000
        regs = dict(pc=SYMS["_VFS_ROOT"], sp=sp, cpsr=4, x0=head, x1=sp+0x70,
                    x2=SYMS["_vfs_context0"], x20=head, x30=SYMS["_bsd_init"]+0x7f4)
        hmp = (f"CPU#0 PC={regs['pc']:016x} SP={sp:016x} PSTATE=00000004 "
               f"X00={head:016x} X01={regs['x1']:016x} X02={regs['x2']:016x} "
               f"X19={regs['x2']:016x} X20={head:016x} X29={sp+0xd0:016x} "
               f"X30={regs['x30']:016x} X08=0000000000004001")
        self.assertEqual(m.hmp_store(hmp, regs, SYMS, head)["value"], "0x4001")
        for text in (hmp + " CPU#1", hmp + " X08=0000000000004001",
                     hmp.replace("X08=", "X07="), hmp.replace("X08=00", "X08=ff"),
                     hmp.replace("X19=ff", "X19=fe"), hmp.replace("X29=ff", "X29=fe")):
            with self.assertRaises(ValueError):
                m.hmp_store(text, regs, SYMS, head)
        for key in regs:
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.hmp_store(hmp, dict(regs, **{key: regs[key] ^ 4}), SYMS, head)
        with self.assertRaisesRegex(ValueError, "arguments"):
            m.hmp_store(hmp, regs, SYMS, head+8)


@unittest.skipUnless(MEDIA and CAPTURES, "requires pinned registry and old kernel stops")
class Original(unittest.TestCase):
    def test_two_filesets_seven_captures(self):
        report = m.review(Path(MEDIA), Path(CAPTURES))
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        self.assertEqual(sha256(raw).hexdigest(), RECEIPT)
        self.assertEqual((report["saved_reads"], report["saved_bytes"]), (1411, 935007))
        self.assertTrue(report["same_value"])
        rows = report["observations"]
        self.assertEqual(len({row["kernel_sha256"] for row in rows}), 2)
        self.assertEqual(sum(row["apfs_log_volume"] == "ramdisk" for row in rows), 5)
        for row in rows:
            self.assertEqual(row["last_mnt_flag_store"]["value"], "0x480d001")
            self.assertEqual(row["bytes_in_mount_first_4096"], 0)
            for key in ("direct_mnt_flag", "sampled_final_vfs_read_only", "cached_f_mntfromname"):
                self.assertIsNone(row[key])
            self.assertFalse(row["md_device_read_only"])
            self.assertFalse(row["last_mnt_flag_store"]["bits"]["MNT_SNAPSHOT"])


if __name__ == "__main__":
    unittest.main()
