"""Host-only tests. Any mutation is confined to memory or a new temporary directory."""
from pathlib import Path
import os
import struct
import tempfile
import unittest

from . import (BOARD_SHA, IMAGE_BYTES, IMAGE_SHA, KERNEL_SHA, LOADED_BYTES,
               MACH_BYTES, MACH_OFFSET, PAGE, PE_BYTES, _header, build,
               capacity, inspect, sha, verify)


ROOT = Path(__file__).resolve().parents[2]
REVIEWED = ROOT / ("m1-work/entry-integration/run-v8lmcOmz/workspace/Build/"
                   "Opd2511B28/DEBUG_CLANGPDB/AARCH64/BoardEntryLogger.efi")
PE = Path(os.environ.get("OPD2511_TRANSPORT_PE", REVIEWED))


class Transcript(unittest.TestCase):
    def test_limit_includes_full_wire_envelope(self):
        for limit in (PE_BYTES, IMAGE_BYTES-1, IMAGE_BYTES, IMAGE_BYTES+1, 1 << 30):
            for raw in (str(limit), hex(limit), f"0X{limit:08X}"):
                with self.subTest(value=raw):
                    info = capacity(f"(bootloader) max-download-size: {raw}\r\n"
                                    "Finished. Total time: 0.005s\r\n")
                    self.assertEqual(info["physical_handoff"], "HOLD")
                    self.assertIs(info["size_fits"], limit >= 26265600)
                    self.assertEqual(info["difference_bytes"], limit-26265600)
        self.assertEqual(capacity("max-download-size: 0x0190c800")["difference_bytes"], 0)

    def test_malformed_limit(self):
        v = "max-download-size: "
        for s in ("", None, b"0x02000000", "max-download-size", v+"0", v+"0x0", v+"-1",
                  v+"+100", v+"0020000000", v+"1_000_000_000", v+"not found", v+"0x20000000 bytes",
                  v+"0x20000000\x00", v+"0x20000000\r\nFAILED", v+"1\n"+v+"1", v+"9"*1200,
                  v+"0x10000000000000000", v+str(1 << 64), v+"2\nOKAY", v+"\u0661"):
            with self.subTest(value=s), self.assertRaises(ValueError):
                capacity(s)


class Layout(unittest.TestCase):
    def test_profile(self):
        self.assertEqual((PAGE, IMAGE_BYTES, PE_BYTES, LOADED_BYTES),
                         (2048, 26265600, 26262016, 26329088))
        header = _header()
        self.assertEqual(len(header), 2048)
        self.assertEqual(header[:8], b"ANDROID!")
        self.assertEqual(struct.unpack_from("<10I", header, 8),
                         (26262016, 0x10008000, 0, 0x11000000, 0, 0x10f00000,
                          0x10000100, 2048, 0, 0))
        self.assertEqual(header[48:], bytes(1604)+struct.pack("<Q", 0x01100000)+bytes(388))

    def test_refuse_other_headers_and_padding(self):
        image = bytearray(IMAGE_BYTES)
        image[:PAGE] = _header()
        for start in (0, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 64, 576, 1632,
                      1651, 1652, 1659, 1660, 2047, 2048+PE_BYTES, IMAGE_BYTES-1):
            with self.subTest(offset=start), self.assertRaisesRegex(
                    ValueError, "magic|profile|auxiliary|address|residue|padding"):
                image[start] ^= 1
                try:
                    inspect(image)
                finally:
                    image[start] ^= 1
        with self.assertRaisesRegex(ValueError, "PE SHA-256"):
            inspect(image)
        for wrong in (b"", image[:PAGE], memoryview(image)[:-1], image+bytes(1)):
            with self.assertRaisesRegex(ValueError, "length"):
                inspect(wrong)

    def test_refuse_non_frozen_pe_and_unsealed_directory(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            fake = tmp/"wrong.efi"
            fake.write_bytes(b"MZ")
            out = tmp/"result"
            with self.assertRaisesRegex(ValueError, "length"):
                build(fake, out)
            with fake.open("ab") as f:
                f.truncate(PE_BYTES)
            with self.assertRaisesRegex(ValueError, "PE SHA-256"):
                build(fake, out)
            self.assertFalse(out.exists())
            with self.assertRaisesRegex(ValueError, "inventory"):
                verify(tmp)


@unittest.skipUnless(PE.is_file() or "OPD2511_TRANSPORT_PE" in os.environ,
                     "provide the frozen BoardEntryLogger.efi via OPD2511_TRANSPORT_PE")
class Frozen(unittest.TestCase):
    def test_frozen_build_and_reverse_binding(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)/"candidate"
            report = build(PE, out)
            self.assertEqual(report, verify(out))
            self.assertEqual(report["physical_handoff"], "HOLD")
            self.assertEqual(report["transport"]["download"], "download:0190c800")
            self.assertEqual(report["transport"]["padding_bytes"], 1536)
            self.assertEqual(report["board"]["panel_id"], "0xd9f319bc")
            self.assertEqual(report["board"]["log_id"], "0xb9f319bc")
            image = (out/"boot.img").read_bytes()
            self.assertEqual(sha(image), IMAGE_SHA)
            payload = image[PAGE:PAGE+PE_BYTES]
            self.assertEqual(payload, PE.read_bytes())
            self.assertEqual(sha(payload), BOARD_SHA)
            self.assertEqual(sha(payload[MACH_OFFSET:MACH_OFFSET+MACH_BYTES]), KERNEL_SHA)
            with self.assertRaises(FileExistsError):
                build(PE, out)
            sidecar = out/"manifest.json"
            data = sidecar.read_bytes()
            sidecar.write_bytes(data.replace(b"HOLD", b"PASS"))
            with self.assertRaisesRegex(ValueError, "manifest"):
                verify(out)
            sidecar.write_bytes(data)
            (out/"unlisted").touch()
            with self.assertRaisesRegex(ValueError, "inventory"):
                verify(out)

    def test_frozen_mutations(self):
        image = bytearray(_header()+PE.read_bytes()+bytes(1536))
        for off in (0, 0x3c, 12324, MACH_OFFSET, MACH_OFFSET+MACH_BYTES-1, 26258256, PE_BYTES-1):
            with self.subTest(offset=off), self.assertRaisesRegex(ValueError, "PE SHA-256"):
                image[PAGE+off] ^= 1
                try:
                    inspect(image)
                finally:
                    image[PAGE+off] ^= 1
        with self.assertRaisesRegex(ValueError, "length"):
            inspect(_header()+image)

    @unittest.skipIf(os.name == "nt", "Windows symbolic links may require privileges")
    def test_refuse_redirected_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d)/"link"
            src.symlink_to(PE.resolve())
            with self.assertRaisesRegex(ValueError, "regular file"):
                build(src, Path(d)/"never")
            redirected = Path(d)/"redirected"
            redirected.symlink_to(d, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "directory"):
                verify(redirected)


if __name__ == "__main__":
    unittest.main()
