"""Source and metadata structure tests only. No Swift, host SDK, VM or network."""
from hashlib import sha256
import os
from pathlib import Path
import plistlib
import re
import unittest

SOURCE = Path(__file__).with_name("Probe.swift").read_text(encoding="utf-8")
MANIFEST = os.getenv("OPD_VZ_MANIFEST")
PIN = "58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a"


def constant(name):
    value, = re.findall(r"^    static let " + name + r"(?:: UInt64)? = (.+)$", SOURCE, re.M)
    return value.strip('"')


class Structure(unittest.TestCase):
    def test_sdk_surface(self):
        self.assertEqual(re.findall(r"^import (\w+)$", SOURCE, re.M), ["Foundation", "Virtualization"])
        self.assertCountEqual(re.findall(r"\bVZ\w+(?:\.\w+)?", SOURCE), [
            "VZVirtualMachine.isSupported", "VZVirtualMachineConfiguration.maximumAllowedCPUCount",
            "VZVirtualMachineConfiguration.maximumAllowedMemorySize", "VZMacOSRestoreImage.image",
            "VZMacHardwareModel",
        ])
        self.assertNotRegex(SOURCE, r"URLSession|latestSupported|fetchLatest|\.write\(|\.start\(|"
                                    r"FileHandle|Process\(|dataRepresentation|\.install\(|\.download\(")

    def test_host_only_and_local_guards(self):
        self.assertEqual(SOURCE.count("VZMacOSRestoreImage.image(from: url)"), 1)
        pos = SOURCE.index("try await VZMacOSRestoreImage")
        for guard in ("guard arm64", "r.virtualizationSupported", "guard maxCPU >= minimumCPU",
                      "guard !arguments.isEmpty else { return r }", 'arguments[0] == "--ipsw"',
                      "guard let url = localIPSW(arguments[1])", "values.isRegularFile == true",
                      "values.isSymbolicLink == false", "values.volumeIsLocal == true",
                      "values.isUbiquitousItem == false", "url.isFileURL"):
            self.assertIn(guard, SOURCE[:pos])
        self.assertIn('var status = "host_only"', SOURCE)

    def test_no_execution_claim(self):
        for name in ("virtualMacIdentityVerified", "signaturePolicyEvaluated", "guestExecuted"):
            self.assertEqual(SOURCE.count(name), 1)
            self.assertIn("let " + name + " = false", SOURCE)
        report = SOURCE.split("struct Report: Encodable {")[1].split("}")[0]
        self.assertNotRegex(report.lower(), r"path|url|uuid|serial|hostname|username")
        self.assertEqual(SOURCE.count("print("), 1)

    def test_match_requires_both_versions_and_model(self):
        gates = ("r.restoreBuild == targetBuild && r.restoreVersion == targetVersion",
                 "guard r.versionMatches == true", "guard r.restoreSupported == true",
                 "guard let selected = image.mostFeaturefulSupportedConfiguration",
                 "selected.hardwareModel", "model.isSupported", "selected.minimumSupportedCPUCount",
                 "selected.minimumSupportedMemorySize", "maxCPU >= max(cpu, minimumCPU)",
                 "maxRAM >= max(ram, minRAM)", "if r.hardwareModelSupported != true",
                 "if r.limitsMeetBothMinimums != true", 'r.status = "release_and_sdk_compatible"')
        offsets = [SOURCE.index(token) for token in gates]
        self.assertEqual(sorted(offsets), offsets)
        self.assertIn("minimumMiB * 1_048_576", SOURCE)

    @unittest.skipUnless(MANIFEST, "set OPD_VZ_MANIFEST to the pinned 26C5035r BuildManifest.plist")
    def test_pinned_virtualmac_floors(self):
        path = Path(MANIFEST)
        self.assertTrue(path.is_file() and not path.is_symlink() and path.stat().st_size == 36512180)
        raw = path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), PIN)
        doc = plistlib.loads(raw)
        self.assertEqual(doc["ProductVersion"] + ".0", constant("targetVersion"))
        self.assertEqual(doc["ProductBuildVersion"], constant("targetBuild"))
        rows = [(i, row) for i, row in enumerate(doc["BuildIdentities"])
                if row["Ap,ProductType"] == "VirtualMac2,1"]
        self.assertEqual([i for i, _ in rows], [65, 131, 197])
        for _, row in rows:
            info = row["Info"]
            self.assertEqual((info["DeviceClass"], info["Ap,VM"]), ("vma2macosap", "0x01"))
            self.assertEqual(info["VirtualMachineMinCPUCount"], int(constant("minimumCPU")))
            self.assertEqual(info["VirtualMachineMinMemorySizeMB"], int(constant("minimumMiB")))
            self.assertEqual(info["VirtualMachineMinHostOS"], constant("minimumHostMajor") + ".0.0")


if __name__ == "__main__":
    unittest.main()
