"""Read-only dependency, recovery and original customer media controls."""
from hashlib import sha256, sha384
import io
import json
import os
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest
from zlib import crc32

from . import cache_paths as paths, cache_supply as supply

A06 = os.getenv("OPD_TRUST_MATERIALS")
A07 = os.getenv("OPD_DESKTOP_MEDIA")


class Controls(unittest.TestCase):
    def test_mixed_weak_and_required(self):
        files = {"one": dict(dependencies=[("weak", "/x"), ("weak", "/y")], staged_search=False,
                             rpath=False),
                 "two": dict(dependencies=[("load", "/x")], staged_search=True, rpath=False)}
        stats, rows = paths.classify(files, {}, {})
        self.assertEqual((stats["required"], stats["weak_only"]), (1, 1))
        self.assertTrue(rows["/x"]["required"])
        self.assertFalse(rows["/y"]["required"])

    def test_link_ancestor(self):
        app = paths.APP + paths.LA
        self.assertIn(paths.APP, paths.prefixes({app}))
        result = paths.placement(app, {paths.APP: dict(kind="link")})
        self.assertEqual(result, dict(kind="link_ancestor", path=paths.APP))
        with self.assertRaises(ValueError):
            paths.prefixes({"/Stuff/../App"})

    def test_job_sources(self):
        agent = paths.LA+"/test.plist"
        for item in (dict(Program="/bin/example"), dict(Program="/x", ProgramArguments=["/x"]),
                     dict(ProgramArguments=[paths.APP+"/usr/libexec/not-present"])):
            with self.assertRaises(ValueError):
                paths.agents({agent: plistlib.dumps(item | dict(Label="test"))}, set())
        with self.assertRaisesRegex(ValueError, "declared roots"):
            paths.bootstrap(dict(SystemRoots=[], Bootstrap={}), {})

    def test_archive_crc_digest_and_length(self):
        original = b"original data"
        entry = {"size": len(original), "crc32": crc32(original)}
        pin = sha384(original).digest()
        supply._archive(io.BytesIO(original), len(original), entry, pin)
        for data, digest in ((original, bytes(48)), (original[:-1], pin), (b"X"+original[1:], pin)):
            with self.assertRaises(ValueError):
                supply._archive(io.BytesIO(data), len(original), entry, digest)

    def test_named_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            member = b"opaque"
            entry = dict(name="test.aea", size=len(member), crc32=crc32(member))
            raw = bytearray(4096)
            struct.pack_into("<4sIQ", raw, 32, b"NXSB", 4096, 1)
            args = folder, entry, sha384(member).digest(), "OS", 4096, sha256(raw).hexdigest()
            self.assertFalse(any(supply.local(*args).values()))
            (folder/"test.aea").write_bytes(member)
            self.assertEqual(supply.local(*args), dict(archive_match=True, raw_match=False))
            (folder/"OS.raw.dmg").write_bytes(raw)
            self.assertTrue(all(supply.local(*args).values()))
            (folder/"OS.raw.dmg").write_bytes(raw[:-1])
            with self.assertRaisesRegex(ValueError, "raw window"):
                supply.local(*args)

    def test_no_implicit_decoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"dyld_cache_format.h").write_text("different revision")
            with self.assertRaisesRegex(ValueError, "unexpected"):
                supply.source_paths(base)
        with self.assertRaisesRegex(ValueError, "dyld pin"):
            paths.literals(bytes(64), [])
        with self.assertRaisesRegex(ValueError, "App universal"):
            paths.imports(bytes(64), "/x")


@unittest.skipUnless(A06 and A07 and (Path(A07)/"dyld-1378").is_dir(),
                     "requires original App, OS metadata, signed receipts and dyld-1378 sources")
class Original(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Keep the regression stable when more originals are cached later.
        with tempfile.TemporaryDirectory() as tmp:
            cls.doc = supply.review(Path(A06), Path(A07), cache=Path(tmp))

    def test_jobs(self):
        boot, agent = self.doc["launchd"], self.doc["agent_coverage"]
        self.assertEqual((boot["app_agents"], boot["app_daemons"], boot["declared_mach_services"]),
                         (10, 0, 23))
        self.assertEqual(agent["required_os_kinds"], {"file": 1, "link_ancestor": 10, "uncataloged": 29})
        self.assertEqual((agent["arm_slices"], agent["unique_paths"], agent["required"]), (20, 62, 40))
        self.assertFalse(boot["program_execution_observed"])

    def test_coverage(self):
        app = self.doc["app_coverage"]
        self.assertEqual((app["required"], app["weak_only"]), (59, 23))
        self.assertEqual(app["loads"], {"load": 240, "weak": 140, "loader": 28})
        self.assertEqual((app["staged_search_files"], app["rpath_files"]), (26, 1))
        self.assertEqual(self.doc["search"]["app_staged_regular_files"], 0)
        self.assertEqual(self.doc["search"]["mtree"][paths.OS], dict(kind="link"))
        self.assertFalse(self.doc["cache_paths_resolved"] or self.doc["guest_acceptance"])

    def test_originals_and_receipt(self):
        info = self.doc["media"]
        self.assertEqual(info["products"], ["Mac17,11", "VirtualMac2,1"])
        self.assertEqual(info["missing_archive_payload"], 13891534848)
        self.assertEqual(info["missing_reference_raw"], 17410555904)
        self.assertEqual(info["selected"]["SystemOS"]["reference_raw_bytes"], 2917138432)
        self.assertNotIn(info["other_member"], [v["member"] for v in info["selected"].values()])
        self.assertIsNone(info["systemos_coverage_of_libraries"])
        cli = json.dumps(self.doc, indent=2, sort_keys=True)+"\n"
        self.assertEqual(sha256(cli.encode()).hexdigest(),
                         "d98df182eaab6235b6d54be24c1c1c8bedcf9742743f75382b4315cc615dacdb")
