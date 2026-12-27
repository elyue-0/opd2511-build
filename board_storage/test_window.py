"""Host-only tests of the read window and transfer receipt."""
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest

from . import window

MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")


class Unit(unittest.TestCase):
    def test_wrong_image_rejected_before_compilation(self):
        with self.assertRaisesRegex(ValueError, "App input pin"):
            window.replay(b"\0", Path("missing"))

    def test_method_source_is_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"canoe-kernel/board/opd2511/package"
            folder.mkdir(parents=True)
            (folder/"IcelandUfsApi.h").write_text("other revision")
            with self.assertRaisesRegex(ValueError, "unexpected IcelandUfsApi.h"):
                window.fragments(Path(tmp))

    def test_short_response(self):
        with self.assertRaisesRegex(ValueError, "transfer identity"):
            window.validate(b"abc", b"ab", b"476 28 161 6 6")

    @unittest.skipUnless(window.REF.is_dir(), "requires saved upstream references")
    def test_extraction_scope(self):
        parts = window.fragments(window.REF)
        self.assertEqual(set(parts), {"types.inc", "members.inc", "methods.inc"})
        self.assertIn("IcelandUfsWindow::configure(", parts["methods.inc"])
        self.assertIn("IcelandUfsWindow::doAsyncReadWrite(", parts["methods.inc"])
        for other in ("authenticatesVolume", "registerService", "start(", "NativeRamBlock"):
            self.assertNotIn(other, "".join(parts.values()))


@unittest.skipUnless(MEDIA, "set OPD_DESKTOP_MEDIA to the verified App folder")
class Original(unittest.TestCase):
    def test_regular_file_to_memory(self):
        report = window.review(Path(MEDIA))
        self.assertFalse(report["driver_started"] or report["device_access"] or
                         report["transfer"]["write_path_entered"])
        self.assertEqual(report["storage_admission"], "HOLD")
        self.assertEqual(report["sealed_streams"]["data_hashes"], 4824)
        self.assertEqual(report["transfer"]["whole_image_read_calls"], 476)
        data = json.dumps(report, indent=2, sort_keys=True)+"\n"
        self.assertEqual(sha256(data.encode()).hexdigest(),
                         "2acb4c553165635986912adedef85baece861763e7aaa888d74c902a3a0b5de0")

    def test_counter_drift(self):
        data = window.inputs.regular(Path(MEDIA)/window.app_seal.APP, window.app_seal.SIZE)
        with self.assertRaisesRegex(ValueError, "transfer counters"):
            window.validate(data, data, b"476 29 161 6 6")
