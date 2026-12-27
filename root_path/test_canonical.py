"""Tests for the offline customer index, with optional pinned original inputs."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import unittest

from . import os_index as index, volume

A06 = os.environ.get("OPD_TRUST_MATERIALS")
A07 = os.environ.get("OPD_DESKTOP_MEDIA")
ROOT = b"/set type=file xattrsdigest=none.0\n. type=dir inode=2\n"
B = index.B


def segments(data):
    """Independent test oracle for a partial final primary span."""
    digest = lambda blob, size: sha256(blob.ljust(size, b"\0")).digest()
    return [(0, 4, digest(data[:4*B], 4*B)), (4*B, 3, digest(data[4*B:], 3*B)),
            (4*B+2, 2, digest(data[4*B:], 4*B)), (4*B+4, 1, digest(data[4*B:], 4*B))]


class Unit(unittest.TestCase):
    def test_index_paths(self):
        sample = ROOT + (b"System type=dir inode=3\nA\\040B inode=4 \\\n xattrsdigest=authapfs.9\n"
                         b"L type=link inode=5\nK inode=6\n..\n..\n")
        rows, stats = index.catalog(sample, {"/System/A B", "/System/L", "/System/K", "/System/X"})
        self.assertEqual(stats, dict(file=2, dir=1, link=1, shared_cache_names=0))
        self.assertEqual(rows["/System/A B"], dict(kind="file", inode=4, stream=9))
        self.assertEqual(rows["/System/K"]["stream"], 6)
        self.assertIsNone(rows["/System/L"]["stream"])
        self.assertNotIn("/System/X", rows)

    def test_bad_paths_and_alias(self):
        for body in (b"../x inode=4\n..\n", b"x\\057y inode=4\n..\n", b"x inode=4\nx inode=4\n..\n",
                     b"x type=dir inode=3\n..\n", b"..\n..\n", b"x inode=4 inode=5\n..\n",
                     b"/set type=dir\n..\n", b"x inode=4 xattrsdigest=unknown.1\n..\n"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                index.catalog(ROOT+body, {"/x"})

    def test_untrusted_bytes(self):
        with self.assertRaisesRegex(ValueError, "msys pin"):
            index.unpack(b"IM4P")
        with self.assertRaisesRegex(ValueError, "PBZE"):
            index._expand(b"pbze", None)
        with self.assertRaisesRegex(ValueError, "digest.db"):
            index.lookup(b"wrong", set())

    def test_tree_links_and_slots(self):
        db = bytearray(2*index.PAGE)
        page = memoryview(db)[index.PAGE:]
        struct.pack_into("<4IHHH", page, 0, 1, 0, 0, 1, 22, 16372, 16372)
        struct.pack_into("<IIB", page, 16372, 0, 2, 0)
        self.assertEqual(index._children(db, [(1, (0, 0))]), [(2, (0, 0))])
        for offset in (4, 8, 12, 16, 18, 20, 16372, 16380):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                altered = db.copy()
                altered[index.PAGE+offset] ^= 1
                index._children(altered, [(1, (0, 0))])

    def test_digest_tail(self):
        data = b"x"*(6*B+1)
        rows = segments(data)
        base = index.compare(rows)
        self.assertEqual(base, dict(padded_bytes=7*B, primary_segments=2, auxiliary_segments=2))
        self.assertTrue(index.compare(rows, data)["all_match"])
        # Matching padded bytes do not constrain the last zero octets.
        self.assertTrue(index.compare(rows, data+b"\0")["all_match"])
        for blob in (b"", data[:-1], data[:4*B], data + bytes(B), b"y"+data[1:]):
            result = index.compare(rows, blob)
            self.assertFalse(result["all_match"])
        self.assertEqual(index.compare(rows, data[:4*B])["compared_segments"], 1)
        changed = rows[:-1]+[(4*B+4, 1, bytes(32))]
        self.assertEqual(index.compare(changed, data)["matching_segments"], 3)

    def test_gap_repeat_truncate(self):
        rows = segments(b"z"*(6*B+1))
        for broken in ([], rows[1:], rows[:-1], rows + rows[-1:], rows[:1]*2, rows[::-1],
                       rows[:2]+[(4*B+2, 1, bytes(32))]+rows[-1:], [(0, 4, b"x")]):
            with self.assertRaises(ValueError):
                index.compare(broken)


@unittest.skipUnless(A06 and A07, "set OPD_TRUST_MATERIALS and OPD_DESKTOP_MEDIA")
class Original(unittest.TestCase):
    def test_review(self):
        from . import canonical
        report = canonical.review(Path(A06), Path(A07))
        self.assertEqual(report["origin"]["customer_products"], ["Mac17,11", "VirtualMac2,1"])
        self.assertEqual(report["coverage"]["pid1_strong"]["match"], [volume.INIT])
        self.assertEqual(report["coverage"]["with_services"]["os_files"], 11)
        jobs = report["coverage"]["recovery_job_plists"]
        self.assertEqual((len(jobs["match"]), len(jobs["uncataloged"])), (7, 2))
        paths = report["paths"]
        for key, n in ((volume.INIT, 83), (volume.PROXY, 23)):
            self.assertTrue(paths[key]["digest"]["all_match"])
            self.assertEqual(paths[key]["digest"]["matching_segments"], n)
        loader = paths[volume.LOADER]["digest"]
        self.assertEqual(paths[volume.LOADER]["primary_in_static_cache"], 2)
        self.assertEqual((loader["matching_segments"], loader["compared_segments"],
                          loader["padded_bytes"]), (0, 183, 4149248))
        self.assertFalse(loader["size_in_range"])
        self.assertIsNone(paths["/usr/local/bin/restored_external"]["kind"])
        self.assertEqual(paths[volume.DAEMONS+"/com.apple.WindowServer.plist"]["kind"], "file")
        self.assertFalse(report["os_image_checked"] or report["guest_acceptance"] or
                         report["boot_demonstrated"] or report["execution_authorized"])
        cli = json.dumps(report, indent=2, sort_keys=True)+"\n"
        self.assertEqual(sha256(cli.encode()).hexdigest(),
                         "c4973fccd94b4be4f92b7c4379e07fd467ad296df6b683d314e4222f40acb4dc")
