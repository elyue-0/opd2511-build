"""Offline declaration checks. All compilation uses the actual pinned source and headers."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from . import apple_probe as apple
from . import hid_declarations as hid
from . import providers as p


class Declarations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.out = cls.root/"cross"
        cls.result = hid.run(cls.out)

    def test_object_and_closure(self):
        result = self.result
        self.assertEqual(result["object_sha256"],"5fdfe7fe553f9878485056859efa080ce9bb80c587b35e0ad40af3f2c122bc4e")
        self.assertFalse(result["apple_sdk_used"] or result["linked"])
        self.assertEqual(result["strong"],["_native_hid_input_allocate","_native_hid_touch_allocate"])
        self.assertEqual(result["local"],["__GLOBAL__sub_I_NativeHidInput.cpp"])
        remaining = result["unmatched_strong"]
        self.assertEqual(len(remaining),79)
        self.assertEqual({key for key in remaining if "IOHIDDevice" not in key},p.FW|set(result["local"]))

    def test_dimensions(self):
        result = self.result["shape"]
        self.assertTrue(result["dimensions_match"] and result["same_as_b31_dump"])
        self.assertFalse(result["target_family_checked"] or result["abi_qualified"])
        self.assertEqual([result[n]["slots"] for n in ("IOService","IOHIDDevice","NativeHidInput")],
                         [272,334,334])
        self.assertEqual(result["IOHIDDevice"]["size"],208)
        self.assertEqual(result["NativeHidInput"]["size"],376)

    def test_real_header_visibility(self):
        source = apple.public(self.root/"apple-public",p.REFS)
        opts = [*p.compiler(self.out),"-nostdlibinc",hid.SOURCE,"-I",source.parent.as_posix(),
                "-c",str(source),"-o",str(self.root/"unused.o")]
        def invoke(args):
            return subprocess.run(args,capture_output=True,text=True,timeout=30)
        self.assertEqual(apple.visibility(opts,source,invoke),[])
        gfx = ["-idirafter",str(self.out/"public/diagnostic")]
        self.assertEqual(apple.visibility(opts+gfx,source,invoke),[hid.GFX])
        both = [*gfx,"-idirafter",str(self.out/"iig")]
        self.assertEqual(apple.visibility(opts+both,source,invoke),list(apple.SDK_HEADERS))
        self.assertFalse((self.root/"unused.o").exists())
        self.assertEqual(apple.classify(True,False,True),"NEEDS_KERNEL_INCLUDE_PATH")
        self.assertEqual(apple.classify(False,True,True),"MISSING_FROM_KERNEL_HEADERS")
        self.assertEqual(apple.classify(True,True,True),"ALREADY_VISIBLE")
        self.assertEqual(apple.classify(True,False,False),"PRESENT_BUT_UNRESOLVED")

    def test_drift_rejected(self):
        public = self.root/"verified"
        source = apple.public(public,p.REFS)
        source.write_bytes(source.read_bytes()+b"\n")
        with self.assertRaisesRegex(ValueError,"public source drift"):
            apple.public(self.root/"reject",public)
        for broken in ("", "Vtable for 'IOHIDDevice' (4 entries).\n   0 | offset_to_top (0)\n\n"):
            with self.assertRaises(ValueError):
                hid.slots(broken,"IOHIDDevice")
        with self.assertRaises(FileExistsError):
            hid.run(self.out)


if __name__=="__main__":
    unittest.main()
