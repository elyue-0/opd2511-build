"""Offline negative controls for KGSL table identity and A840 profile qualification."""
import copy
import shutil
import subprocess
import unittest

from android_gpu import HERE, compare_power, ids, topology


class AndroidGpuControls(unittest.TestCase):
    def test_kgsl_slice_field(self):
        self.assertIsNone(topology(None))
        for count, raw in ((1, 1), (2, 3), (3, 7)):
            with self.subTest(count=count):
                view = topology(raw)
                self.assertEqual(view["active_count"], count)
                self.assertEqual(view["gmem_bytes"], count * (6 << 20))
                self.assertEqual(view["chip_id"], hex(0x44050a01 + 16 * count))
        self.assertEqual(topology(0x31), topology(1))
        for mask in (0, 0x70, 15, -1, 1 << 32):
            with self.subTest(mask=mask), self.assertRaises(ValueError):
                topology(mask)

    def test_canoep_sg_distinct(self):
        selected = ids("qcom,msm-id = <661 0x20000>;")
        self.assertTrue(selected <= ids("qcom,msm-id = <0x294 0x20000>, <0x295 0x20000>;"))
        self.assertFalse(selected & ids("qcom,msm-id = <0x2e7 0x20000>;"))

    def test_power_rows_checked_in_full(self):
        # Identical peaks are insufficient. Check intermediate levels and per-bin selectors.
        rows = [dict(index=0, speed_bin=0xdd, initial=1, hz=[1050000000, 222000000, 160000000])]
        for name, value in (("initial", 2), ("speed_bin", 0xfc), ("hz", [1050000000, 211000000, 160000000])):
            live = copy.deepcopy(rows)
            live[0][name] = value
            with self.subTest(field=name), self.assertRaisesRegex(ValueError, "bins differ"):
                compare_power(rows, live)

    @unittest.skipUnless(shutil.which("clang++-22"), "arm64e Clang not installed")
    def test_compiler_inputs_arm64e(self):
        # Syntax only, no KMD symbols, Apple frameworks or device access.
        source = """
#include "android_profile.hpp"
constexpr auto key = opd2511_gen821_compiler_key;
constexpr uint32_t id = 0x44050a31, full = 18u << 20;
static_assert(key(id, 7, full, true) == id);
static_assert(!key(id, 7, full, false));
static_assert(!key(0x44050a01, 7, full, true));
static_assert(!key(0x44050a32, 7, full, true));
static_assert(!key(0x44050a21, 3, 12u << 20, true));
static_assert(!key(id, 7, 12u << 20, true));
static_assert(!key(id, 0x70, full, true));
static_assert(!key(id, 0x31, full, true));
static_assert(!key(id, 0x107, full, true));
static_assert(!key(id, 0xf, full, true));
"""
        subprocess.run(["clang++-22", "--target=arm64e-apple-macos15", "-ffreestanding",
                        "-std=c++20", "-Werror", "-fsyntax-only", "-I", HERE, "-x", "c++", "-"],
                       input=source, text=True, check=True)


if __name__ == "__main__":
    unittest.main()
