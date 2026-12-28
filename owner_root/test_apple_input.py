"""Protect the scope and fixed-format records exposed by the Intel job."""
from hashlib import sha256
import unittest

from . import apple_archive as aa, apple_policy as ap, embedded


class Inputs(unittest.TestCase):
    def test_members(self):
        self.assertEqual(ap.APP_END, aa.INPUTS['SystemOS'][0]-71)
        self.assertEqual(ap.APP_END-ap.APP_START, 33111538+47)
        self.assertEqual(embedded.MANIFEST_BYTES, 426528)
        self.assertEqual(len(bytes.fromhex(embedded.APP_SHA384)), 48)
        previous = 0
        for offset, size, _, transport, signed in aa.INPUTS.values():
            self.assertLess(previous, offset)
            previous = offset+size
            self.assertLess(previous, ap.ARCHIVE)
            self.assertEqual(len(bytes.fromhex(transport)), 32)
            self.assertEqual(len(bytes.fromhex(signed)), 48)

    def test_wrong_image(self):
        with self.assertRaises(ValueError):
            ap.measured_app(b'not an IPSW')
        with self.assertRaises(ValueError):
            ap.make(None, None, None, None, b'wrong disk', {})

    def test_different_anchor(self):
        with self.assertRaises(ValueError):
            embedded.emit_verified_app(bytes(embedded.MANIFEST_BYTES), bytes(395),
                                       sha256(bytes(396)).hexdigest())

    def test_identifier_scope(self):
        self.assertEqual(aa.context_observation(0, b'absent\n'),
                         dict(context_exit=0, identifier_present=False))
        self.assertEqual(aa.context_observation(4, b'unreported'), dict(context_exit=4))
        self.assertFalse(aa.context_observation(0, b'identifier 32 0\n')['identifier_matches_signed_dgst'])
        for bad in (b'identifier 32 1\n', b'identifier 48 0', b'identifier 48 1\nextra',
                    b'identifier 48 2\n', b'absent\n\n'):
            with self.assertRaises(ValueError):
                aa.context_observation(0, bad)

    def test_refuses_redirect(self):
        with self.assertRaises(ValueError):
            ap.NoRedirect().redirect_request(None)


if __name__ == '__main__':
    unittest.main()
