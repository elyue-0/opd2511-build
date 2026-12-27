"""Differentiate raw two-link observations with no MMIO stubs or bus access."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from offline.boot_contract.upstream import section
from .compare import compare, sources
from .snapshot import describe, load, need

HERE = Path(__file__).resolve().parent
WARN = ["-Wall", "-Wextra", "-Werror"]
HOST = [*WARN, "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
ARM = [*WARN, "--target=arm64e-apple-macos26", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
       "-mgeneral-regs-only", "-Oz", "-std=c11"]


def fixture(tmp):
    snapshot = describe(*load())
    log, code = sources()
    compare(snapshot, log, code)
    t = snapshot["timings"]
    rows = []
    for m in t["modes"]:
        fields = [m["hz"], t["link_width"], *m["h_per_link"], t["height"], *m["v"]]
        rows.append("{" + ", ".join(map(str, fields)) + "},\n")
    (tmp / "dt_modes.inc").write_text("".join(rows))
    body = section(code["IcelandDpuDirect.cpp"], "const uint32_t hStart = hpw + hbp",
                   "for (int i = 0; i < 2; ++i) {")
    need(body.strip().endswith("const uint32_t dVsync = (vpw << 16);") and
         all(line.strip().startswith("const uint32_t ") for line in body.splitlines() if line.strip()),
         "isolate upstream arithmetic")
    (tmp / "upstream_arithmetic.inc").write_text(body)


def compile_arm(tmp, module, symbols):
    obj = tmp / (module + "_arm64e.o")
    subprocess.run(["clang-22", *ARM, "-I", tmp, "-c", HERE / (module + ".c"), "-o", obj], check=True)
    nm = lambda *args: subprocess.check_output(["llvm-nm-22", *args, obj], text=True).strip()
    need(not nm("-u"), "undeclared runtime dependency")
    need(set(nm("-g", "-j").splitlines()) == {"_" + x for x in symbols}, "object exports")
    return obj


class TestTiming(unittest.TestCase):
    def test_differential(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            env = dict(os.environ, TMPDIR=folder)
            fixture(tmp)
            subprocess.run(["clang-22", "-std=c11", *HOST, "-c", HERE / "timing.c",
                            "-o", tmp / "host.o"], check=True, env=env)
            subprocess.run(["clang++-22", "-std=c++17", *HOST, "-I", tmp, HERE / "timing_host.cpp",
                            tmp / "host.o", "-o", tmp / "check"], check=True, env=env)
            line = subprocess.check_output([tmp / "check"], text=True, env=env)
            self.assertIn("PASS 49 link combinations and 8064 one-bit faults", line)
            print(line.rstrip())

    def test_freestanding(self):
        with tempfile.TemporaryDirectory() as folder:
            compile_arm(Path(folder), "timing", ["opd2511_nominal_hz"])


if __name__ == "__main__":
    unittest.main()
