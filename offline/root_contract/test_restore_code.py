"""Offline integrity controls for the original recovery pair.

Explicit original-file run from build-ci, with no mount and no network

    OPD_RESTORE_RAMDISK=../m1-work/stock-restore-iwg0vqq4/component.im4p \
    OPD_RESTORE_RECEIPT=../m1-work/restore-inputs-jMztvhRm/metadata.json \
    OPD_RESTORE_CODE=../m1-work/restore-code-I0AZih3n.json \
    python3 -B -m unittest -v offline.root_contract.test_restore_code

The reader also requires the existing pinned local APFS volume, package
cache, stock manifest and kernel. No synthetic success path or policy mocks.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import struct
import unittest


VARIABLES = ("OPD_RESTORE_RAMDISK", "OPD_RESTORE_RECEIPT", "OPD_RESTORE_CODE")
REFERENCE = "48d0cc41272346588c6be588ee10f281febe318187d501dbbd998b4fbf64db23"


def changed(blob, offset):
    """One in-memory error, never written back to the file or volume."""
    if not 0 <= offset < len(blob):
        raise ValueError("bad test offset")
    return blob[:offset] + bytes([blob[offset] ^ 1]) + blob[offset+1:]


def identity(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode):
        raise ValueError("local regular input required")
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def offsets(data, sig):
    """Locate special slots and an interior text byte in an already verified slice."""
    pos = 32
    sections = {}
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:
            for j in range(struct.unpack_from("<I", data, pos+64)[0]):
                name, seg, _, n, start = struct.unpack_from("<16s16sQQI", data, pos+72+80*j)
                if seg.rstrip(b"\0") == b"__TEXT":
                    sections[name.rstrip(b"\0")] = (start, n)
        pos += size
    _, size, count = struct.unpack_from(">3I", data, sig)
    slots = dict(struct.iter_unpack(">II", data[sig+12:sig+12+8*count]))
    return sections, {k: sig + v for k, v in slots.items()}, data[sig:sig+size]


class OriginalRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not any(os.environ.get(k) for k in VARIABLES):
            raise unittest.SkipTest("no private fixtures selected, explicitly set " + ", ".join(VARIABLES))
        if not all(os.environ.get(k) for k in VARIABLES):
            raise ValueError("incomplete private fixture selection")
        from offline.root_contract import restore_code as rc
        cls.rc = rc
        disk, receipt, report = [Path(os.environ[k]) for k in VARIABLES]
        companion = receipt.parent / Path(rc.inv.COMPANION).name
        volume = rc.inputs.LAB / ("volume-" + rc.inputs.VOLUMES["restore"][0][:16]) / "volume.apfs"
        cls.before = {p: identity(p) for p in (disk, receipt, report, companion, volume)}
        raw = rc.inputs.regular(report, 1 << 20)
        if sha256(raw).hexdigest() != REFERENCE:
            raise ValueError("unreviewed reference report")
        cls.expected = json.loads(raw)
        cls.actual = rc.review(disk, receipt)
        if cls.expected != cls.actual:
            raise ValueError("original-file review drift")
        cls.payload = rc.inputs.regular(companion, 23323)
        cls.entries, _ = rc.cache(cls.payload)
        cls.slices = []
        for path, blob in rc.contents().items():
            for j, expected in enumerate(cls.expected["files"][path]):
                _, sub, start, size, _ = struct.unpack_from(">5I", blob, 8+20*j)
                data = blob[start:start+size]
                at = expected["signed_bytes"]
                sections, slots, signature = offsets(data, at)
                parts = rc.signed_parts(signature)
                cls.slices.append((path, sub, expected, data, sections, slots, parts))
        if len(cls.slices) != 4:
            raise ValueError("need both original files and both slices")

    @classmethod
    def tearDownClass(cls):
        if any(identity(path) != before for path, before in cls.before.items()):
            raise AssertionError("local input changed during review")

    def test_originals_and_rows(self):
        self.assertEqual(self.expected, self.actual)
        self.assertEqual(self.actual["cache_rows"], 1058)
        self.assertIn("No IM4M, personalization, guest cache load, AMFI acceptance or EL0", self.actual["scope"])
        for path, sub, expected, _, _, _, parts in self.slices:
            with self.subTest(path=path, sub=hex(sub)):
                key = (sha256(parts[0]).digest()[:20], 2, 0)
                slot = expected["cache_row"]
                self.assertEqual(self.entries[key], slot)
                self.assertEqual(struct.unpack_from("<20sBB", self.payload, 47+22*slot), key)

    def test_signed_text_and_final_partial_page(self):
        for path, sub, expected, data, sections, _, _ in self.slices:
            start, n = sections[b"__text"]
            end = expected["signed_bytes"]
            self.assertGreater(end % 16384, 0)
            for label, pos in (("text", start + n//2), ("last", end - 1)):
                with self.subTest(path=path, sub=hex(sub), page=label):
                    with self.assertRaisesRegex(ValueError, "signed code page mismatch"):
                        self.rc.verify_slice(changed(data, pos), sub, path, self.entries)

    def test_embedded_metadata_and_all_present_special_slots(self):
        for path, sub, _, data, sections, slots, parts in self.slices:
            positions = {k: v + len(parts[k]) - 1 for k, v in slots.items() if 0 < k < 0x10000}
            positions[1] = sections[b"__info_plist"][0]
            self.assertIn(2, positions)
            for slot, pos in positions.items():
                with self.subTest(path=path, sub=hex(sub), slot=slot):
                    with self.assertRaisesRegex(ValueError, "signed metadata mismatch"):
                        self.rc.verify_slice(changed(data, pos), sub, path, self.entries)

    def test_signature_required_and_full_allocation_pinned(self):
        for path, sub, expected, data, _, _, _ in self.slices:
            with self.subTest(path=path, sub=hex(sub)):
                with self.assertRaisesRegex(ValueError, "signature bounds"):
                    self.rc.verify_slice(data[:expected["signed_bytes"]], sub, path, self.entries)
                reason = "unknown dyld tail" if path.endswith("/dyld") else "launchd signature allocation"
                with self.assertRaisesRegex(ValueError, reason):
                    self.rc.verify_slice(changed(data, len(data)-1), sub, path, self.entries)

    def test_damaged_cms_and_unrelated_original_directory(self):
        for i, (path, sub, _, data, _, slots, parts) in enumerate(self.slices):
            with self.subTest(path=path, sub=hex(sub)):
                with self.assertRaises(ValueError):
                    self.rc.verify_slice(changed(data, slots[0x10000] + 8), sub, path, self.entries)
                # Both parts are intact originals. They came from different slices.
                other = self.slices[i ^ 1][-1][0]
                self.assertNotEqual(parts[0], other)
                with self.assertRaisesRegex(ValueError, "detached CMS verification failed"):
                    self.rc.cms_verify(parts[0x10000][8:], other)

    def test_unrelated_cache_row_is_not_a_match(self):
        for path, sub, expected, data, _, _, _ in self.slices:
            with self.subTest(path=path, sub=hex(sub)):
                row = expected["cache_row"]
                other = {k: v for k, v in self.entries.items() if v == row+1}
                self.assertEqual(len(other), 1)
                with self.assertRaisesRegex(ValueError, "CodeDirectory absent"):
                    self.rc.verify_slice(data, sub, path, other)
                with self.assertRaisesRegex(ValueError, "invalid cache ordering or flags"):
                    self.rc.cache(changed(self.payload, 47 + 22*row + 21))

    def test_incomplete_or_unpinned_companion(self):
        with self.assertRaisesRegex(ValueError, "cache envelope"):
            self.rc.cache(self.payload[:-1])
        with self.assertRaisesRegex(ValueError, "unreviewed companion"):
            self.rc.cache(changed(self.payload, 27))


if __name__ == "__main__":
    unittest.main()
