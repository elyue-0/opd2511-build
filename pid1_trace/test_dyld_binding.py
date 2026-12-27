"""Parser controls use tiny, unsigned metadata fragments. Evidence tests open only the pinned volume."""
import hashlib
import json
import os
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest

from . import dyld_binding as b, dyld_symbols as s


def table(ordinal=1, pool=b"name\0", index=0, addend=None):
    fmt = 1 if addend is None else 2
    fields = struct.pack("<7I", 0, 28, 32, 32+fmt*4, 1, fmt, 0)
    blob = fields + bytes(4) + struct.pack("<I", ordinal | (index << 9))
    return blob + (b"" if addend is None else struct.pack("<i", addend)) + pool


class Controls(unittest.TestCase):
    def test_subordinate_fields(self):
        self.assertEqual(s.imports(table(0xfd, addend=-1), 1), [s.Import(-3, False, b"name", -1)])
        self.assertEqual(s.imports(table(0x101), 1), [s.Import(1, True, b"name", 0)])
        self.assertEqual(s.imports(table(240), 240)[0].ordinal, 240)
        self.assertEqual(s.imports(table(0), 0)[0].ordinal, 0)

    def test_reject_unmeasured_ordinal_and_name(self):
        for bad in (table(2), table(0xfc), table(0xfe), table(0xff), table(pool=b"x"),
                    table(pool=b"\0"), table(index=5), table()[:35]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.imports(bad, 1)

    def test_reject_unreviewed_import_layout(self):
        for i, n in enumerate((1, 4, 27, 35, 65537, 3, 1)):
            value = bytearray(table())
            struct.pack_into("<I", value, 4*i, n)
            with self.subTest(field=i), self.assertRaises(ValueError):
                s.imports(value, 1)

    def test_uleb(self):
        self.assertEqual(s.uleb(b"\xff"*9+b"\x01", 0, 10), (2**64-1, 10))
        for data in (b"", b"\x80", b"\x80\0", b"\xff"*10+b"\x00", b"\xff"*9+b"\x02"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                s.uleb(data, 0, len(data))

    def test_export_metadata(self):
        node = b"\0\x01x\0\x05"
        self.assertEqual(s.exports(node+b"\x02\0\x02\0", 1), {b"x": s.Export(0, value=2)})
        self.assertEqual(s.exports(node+b"\x04\x08\x01z\0\0", 1), {b"x": s.Export(8, 1, b"z")})
        self.assertEqual(s.exports(node+b"\x03\x10\x01\x02\0", 0), {b"x": s.Export(16, value=1, auxiliary=2)})

    def test_reject_corrupt_tries(self):
        node = b"\0\x01x\0\x05"
        for data in (b"", b"\0\x01x\0\0", b"\0\x01x\0\x7f", node+b"\x02\0\x02\0x",
                     b"\0\x02x\0\x08y\0\x08\0\0", b"\0\x02x\0\x08x\0\x08\0\0",
                     node+b"\x02\0", node+b"\x03\x08\x02\0\0", node+b"\x03\x08\x01z\0",
                     node+b"\x02\x10\x01\0", node+b"\x02\x03\x01\0", node+b"\0"*10):
            with self.subTest(data=data), self.assertRaises(ValueError):
                s.exports(data, 1)

    def test_alias_reexport_cycle_and_missing_provider(self):
        libs = {
            "a": SimpleNamespace(paths=[("reexport", "b")], exports={}),
            "b": SimpleNamespace(paths=[("reexport", "a"), ("load", "c")],
                                 exports={b"a": s.Export(8, 2, b"b")}),
            "c": SimpleNamespace(paths=[], exports={b"b": s.Export(0)})}
        self.assertEqual(b.search(libs, "a", b"a"), (["a", "b", "c"], 0))
        self.assertIsNone(b.search(libs, "a", b"b"))
        self.assertIsNone(b.search(libs, "a", b"missing"))
        del libs["c"]
        with self.assertRaisesRegex(ValueError, "outside measured"):
            b.search(libs, "a", b"a")


A07 = os.getenv("OPD_DESKTOP_MEDIA")


@unittest.skipUnless(A07, "requires original recovery volume and pinned graph receipt")
class Originals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = b.review(Path(A07))

    def test_first_dependency_and_reexports(self):
        init = self.data["names"]["launchd"]
        first = init["first_required"]
        self.assertEqual((init["interpreter"], init["interpreter_rows"]), (b.LOADER, 0))
        self.assertEqual((init["imports"], init["weak_imports"]), (654, 1))
        self.assertEqual((first["path"], first["ordinal"], first["rows"], len(first["providers"])),
                         (b.SYSTEM, 1, 567, 24))
        self.assertEqual(first["versions"], [0x54f2803, 0x10000])
        self.assertEqual(first["reexport_commands"], 39)
        row, weak, cmp1, cmp2 = init["first_and_special_rows"]
        self.assertEqual((row["row"], row["name"], row["route"]),
                         (0, "__NSConcreteGlobalBlock", [b.SYSTEM, "/usr/lib/system/libsystem_blocks.dylib"]))
        self.assertTrue(weak["weak_import"])
        self.assertEqual([e["name"] for e in (cmp1, cmp2) if e["flags"] == s.RESOLVER],
                         ["_strcmp", "_strncmp"])

    def test_optional_and_runtime_remain_separate(self):
        self.assertEqual(self.data["names"]["rows"], dict(total=6635, in_graph_name=6563,
                         runtime_weak_lookup=53, external_weak_name_only=19))
        self.assertEqual(self.data["names"]["in_graph_subsets"], dict(
            resolver=59, weak_import=33, nonzero_addend=3))
        opt = self.data["optional_export_check"]
        self.assertEqual(opt["missing_metadata"], ["_CodeSignature/CodeResources"])
        self.assertIsNone(opt["runtime_accepted"])
        self.assertTrue(all(val is None for val in self.data["runtime"].values()))

    def test_root_scope(self):
        env = self.data["environment"]
        self.assertEqual(env["census"]["dyld_shared_cache_names"], 0)
        self.assertIsNone(env["cache_mappings_observed"])
        self.assertEqual(env["launchd"]["external"][b.login.CONFIG]["kind"], "absent")
        self.assertEqual(self.data["closure"]["sections"][b.LIBDYLD],
                         {"__TPRO_CONST,__dyld_apis": 8, "__DATA_CONST,__helper": 8})
        self.assertEqual(self.data["closure"]["files"], 57)
        raw = (json.dumps(self.data, indent=2, sort_keys=True)+"\n").encode("ascii")
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "af74380c8d44277261ab07dcde08b9b672e3ac2198eba7b3fda4ef1ef2bbd77d")


if __name__ == "__main__":
    unittest.main()
