"""Negative controls use synthetic log fragments and no saved credentials or firmware."""
import unittest

from boot_contract import chosen as c


def events():
    error = b"AppleImage4: magazine[%04d]: failed to read nonce slot data: 2\n"
    return [
        bytes(range(256)),
        b"".join(error % i for i in range(12)) + c.ASMB,
        c.VM,
        c.CACHE + c.INIT,
        b"AMFI: /sbin/launchd" + c.DENIAL + b"AMFI: /usr/lib/dyld" + c.DENIAL,
    ]


def snapshots(parts):
    return [b"".join(parts[:i]) for i in range(1, len(parts)+1)]


class ChosenTest(unittest.TestCase):
    def test_ring(self):
        prev = bytes(range(256)) + b"old"*1800 + bytes(reversed(range(256)))
        new = b"recent" * 2000
        ring = (prev+new)[-16384:]
        self.assertEqual(c.appended(prev, ring), new)
        for sample in (ring[:-1], b"X" + ring[1:], ring[:-128]+prev[-128:], bytes(16384)):
            with self.assertRaisesRegex(ValueError, "discontinuity"):
                c.appended(prev, sample)

    def test_order(self):
        items = events()
        self.assertEqual(c.sequence(snapshots(items), False), "launchd_then_dyld_rejected")
        for index, wrong in (
            (1, items[1].replace(b"0001", b"0000")),
            (1, items[1].replace(b"slot data: 2", b"slot data: 3", 1)),
            (1, c.ASMB + items[1][:-len(c.ASMB)]),
            (2, items[2]+c.CACHE),
            (3, c.INIT+c.CACHE),
            (4, b"AMFI: /usr/lib/dyld"+c.DENIAL+b"AMFI: /sbin/launchd"+c.DENIAL),
            (4, items[4]+c.DENIAL),
        ):
            altered = items.copy()
            altered[index] = wrong
            with self.subTest(index=index), self.assertRaises(ValueError):
                c.sequence(snapshots(altered), False)

    def test_distinct_stops(self):
        items = events()
        with self.assertRaisesRegex(ValueError, "compression control"):
            c.sequence(snapshots(items), True)
        items[4] = c.COMPRESSED * 2 + b"err 45\n"
        self.assertEqual(c.sequence(snapshots(items), True), "type_4_unregistered_errno_45")
        with self.assertRaisesRegex(ValueError, "denial sequence"):
            c.sequence(snapshots(items), False)

    def test_invalid_static_shape(self):
        for sample in (b"", b"\0"*48, b"\x01"+b"\0"*7, b"\x01"+b"\0"*7+b"k"*32+b"\xff"*4):
            with self.assertRaises(ValueError):
                c.inventory(memoryview(sample))


if __name__ == "__main__":
    unittest.main()
