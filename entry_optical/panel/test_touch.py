"""Test the adapter against the upstream coordinate reader and rotation primitives."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from offline.boot_contract.upstream import section
from .compare import CACHE
from .snapshot import ROOT, describe, load, need, sealed
from .test_timing import HERE, HOST, compile_arm

ROTATION_SHA = "271c3a91b2d50f01b555c0203063b1517992f49c0bbafdd7959990954c8467da"
PROTOCOL_SHA = "4c6b05adc1440733158eafda1ce04e1500144a96835da384275d3d975ac404dc"
HEADER_SHA = "126b03cea473a36538582d1b4ba148536eac0cd2d8839c3929c58fb4f58c36c6"
SYMBOLS = ["opd2511_targets", "opd2511_calibrate", "opd2511_observe_rotation", "opd2511_map_contacts"]


def fixture(tmp):
    record = describe(*load())
    need(record["touch"]["raw"] == [24000, 33920] and record["touch"]["mount"] is None, "raw touch extent")
    path = Path(os.environ.get("OPD_TOUCH_ROTATION", ROOT.parent / "round4/a10/panel/refs/TouchRotation.h"))
    (tmp / "TouchRotation.h").write_bytes(sealed(path, ROTATION_SHA))
    src = CACHE / "canoe-kernel/board/opd2511/package/touch"
    (tmp / "IcelandNvtProtocol.h").write_bytes(sealed(src / "IcelandNvtProtocol.h", HEADER_SHA))
    code = sealed(src / "IcelandNvtProtocol.c", PROTOCOL_SHA).decode()
    # Keep the exact coordinate reader and its transport functions only.
    (tmp / "reader.c").write_text(
        '#include "IcelandNvtProtocol.h"\n#include <string.h>\n' +
        section(code, "static int bus_write(", "static void delay_ms(") +
        section(code, "int nvt_set_page(", "int nvt_write(") +
        section(code, "static int read_at(", "uint32_t nvt_crc32_words(") +
        code[code.index("int nvt_read_coords_nt36536("):])


class TestTouch(unittest.TestCase):
    def test_freestanding(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            fixture(tmp)
            compile_arm(tmp, "touch", SYMBOLS)

    def test_contacts(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            fixture(tmp)
            env = dict(os.environ, TMPDIR=folder)
            subprocess.run(["clang-22", "-std=c11", *HOST, "-I", tmp, tmp / "reader.c",
                            HERE / "touch.c", HERE / "touch_host.c", "-o", tmp / "check"], check=True, env=env)
            result = subprocess.check_output([tmp / "check"], text=True, env=env)
            self.assertIn("PASS 4 mounts x 4 rotations x 10 contacts", result)
            print(result.rstrip())


if __name__ == "__main__":
    unittest.main()
