"""In-memory control flow only. No synthetic case provides a build receipt."""
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from build_host import sdk_inventory as sdk


class Inventory(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.work = Path(t.name)
        self.out = self.work / "reports"
        self.out.mkdir()

    def test_tool_missing_differs_from_compile_failure(self):
        for message, status in ((b"missing Metal Toolchain", "TOOLCHAIN_UNAVAILABLE"),
                                (b"unknown source", "FAILED")):
            proc = subprocess.CompletedProcess([], 1, stderr=message)
            with patch.object(sdk.subprocess, "run", return_value=proc) as run:
                result = sdk.optional_metal(self.work, self.out)
                self.assertEqual(result["status"], status)
                self.assertNotIn("sha256", result)
                self.assertEqual(run.call_count, 1)
                self.assertFalse(result["gpu_submission"])
                self.assertEqual(list(self.out.iterdir()), [])

    def test_output_checked_before_publish(self):
        (self.work / "grid.metallib").write_bytes(bytes(88))
        with patch.object(sdk.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(ValueError, "unexpected library"):
                sdk.optional_metal(self.work, self.out)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_aliased_sdk_root_and_escaping_header(self):
        # macOS temporary paths can traverse /var -> /private/var.
        real = self.work / "actual"
        sdkpath = self.work / "alias"
        headers = real / "System/Library/Frameworks/Kernel.framework/Headers"
        hdr = headers / sdk.SDK_HEADERS[0]
        hdr.parent.mkdir(parents=True)
        hdr.write_text("local")
        sdkpath.symlink_to(real, target_is_directory=True)
        with patch.object(sdk, "visibility", return_value=[sdk.SDK_HEADERS[0]]):
            r = sdk.headers(sdkpath, self.work)
            self.assertEqual(r["headers"][sdk.SDK_HEADERS[0]]["bytes"], 5)
            external = self.work / "other.h"
            external.write_text("external")
            hdr.unlink()
            hdr.symlink_to(external)
            with self.assertRaisesRegex(ValueError, "unexpected SDK member"):
                sdk.headers(sdkpath, self.work)

    def test_userspace_does_not_qualify(self):
        root = self.work / "System/Library/Frameworks"
        k = root / "Kernel.framework/Headers"
        k.mkdir(parents=True)
        h = root / "HIDDriverKit.framework/Headers/IOHIDDevice.h"
        h.parent.mkdir(parents=True)
        h.write_text("user")
        with patch.object(sdk, "visibility", return_value=[]):
            r = sdk.headers(self.work, self.work)
            self.assertFalse(r["abi_qualified"])
            self.assertEqual(r["headers"][sdk.SDK_HEADERS[0]],
                             dict(in_kernel_headers=False, elsewhere_in_sdk=True))
        with patch.object(sdk, "visibility", return_value=[sdk.SDK_HEADERS[0]]):
            with self.assertRaisesRegex(ValueError, "visibility mismatch"):
                sdk.headers(self.work, self.work)


if __name__ == "__main__":
    unittest.main()
