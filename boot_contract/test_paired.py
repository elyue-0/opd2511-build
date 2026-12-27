"""Check that the cross-capture comparison excludes only independently checked fields."""
import struct
import unittest

from boot_contract import paired as p


def fixture(tag, *, final):
    off = dict(ARGS_OFF=0, DIAG_OFF=0x480, TOP_OFF=0x4000, TABLE_OFF=0x2000, LOG_OFF=0x1000)
    raw = bytearray(off["TOP_OFF"])
    p.HEADER.pack_into(raw, off["DIAG_OFF"], p.MAGIC, p.MAGIC ^ 0xffffffff, tag, tag ^ 0xffffffff,
                       0x46d65380, 3200, off["TABLE_OFF"], 0, 0, off["LOG_OFF"])
    # Stand in for decode.inspect's result. These zero fields are invalid as an optical record.
    payload = None
    if final:
        payload = bytes(18) + struct.pack("<I", tag) + bytes(2)
        start = off["DIAG_OFF"] + p.HEADER.size
        raw[start:start+25] = payload + b"\x30"
    return [memoryview(raw), off, 0, tag, payload]


class PairedTest(unittest.TestCase):
    def test_verified_exclusions(self):
        for final in (False, True):
            left, right = (fixture(tag, final=final) for tag in (0x50000001, 0x50000002))
            view = p.split(*left)
            self.assertEqual(view, p.split(*right))
            self.assertEqual(sum(map(len, view)), 0x4000 - (14 if final else 8))
            right[0][0x47f] ^= 1
            self.assertNotEqual(view, p.split(*right))

    def test_evidence_binding(self):
        for final in (False, True):
            for field in (0, 8, 12, 32, 40, 48, 56, 64, 82, 86, 88, 89, 0x3b7f):
                case = fixture(0x50000001, final=final)
                case[0][0x480+field] ^= 1
                with self.subTest(final=final, field=field), self.assertRaises(ValueError):
                    p.split(*case)
            case = fixture(0x50000001, final=final)
            case[0] = case[0][:-1]
            with self.assertRaisesRegex(ValueError, "page bounds"):
                p.split(*case)


if __name__ == "__main__":
    unittest.main()
