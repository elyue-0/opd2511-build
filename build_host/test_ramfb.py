"""Offline controls. No QEMU, package, live guest or archiving operation."""
from hashlib import sha256
from unittest.mock import patch
import unittest

from build_host import ramfb as r


class Ramfb(unittest.TestCase):
    @patch.object(r.subprocess,"check_output")
    def test_reject_before_unpack(self,launch):
        for data in (bytes(174647),bytes(174648),bytes(174649)):
            with self.assertRaisesRegex(ValueError,"package"):
                r.package(data)
        launch.assert_not_called()

    def test_shape_cannot_substitute_for_sourced_rom(self):
        data = bytearray(28672)
        data[:3] = bytes.fromhex("55aa38")
        data[-1] = -sum(data)&255
        self.assertEqual(sum(data)%256,0)
        with self.assertRaisesRegex(ValueError,"ROM"):
            r.verify_rom(data)

    def test_special_files_and_size(self):
        with self.assertRaisesRegex(ValueError,"file type"):
            r.read(r.ROOT,0)
        with self.assertRaisesRegex(ValueError,"file type"):
            r.read(r.ROOT/"build_host/ramfb.py",1)

    @unittest.skipUnless(r.FD.is_file(),"sealed 3 MiB ArmVirt firmware required")
    def test_exact_driver_and_mutations(self):
        raw = r.read(r.FD,3145728)
        result = r.driver(raw)
        self.assertEqual(result["driver"],"QemuRamfbDxe")
        self.assertEqual(result["pe_bytes"],21504)
        self.assertEqual(result["fw_cfg"],"etc/ramfb")
        changed = raw[:-1]+bytes([raw[-1]^1])
        self.assertNotEqual(sha256(raw).digest(),sha256(changed).digest())
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            r.driver(changed)
        with patch.object(r,"PE_SHA","0"*64),self.assertRaisesRegex(ValueError,"executable"):
            r.driver(raw)


if __name__=="__main__":
    unittest.main()
