"""No device access or VM launch. Private material tests require the WSL checkpoint."""
from binascii import crc_hqx
from pathlib import Path
import struct
import tempfile
import unittest

from board_entry_memory import prelog
from bootstrap_trace import faults, verify
from entry_board import checkpoint as pin
from entry_telemetry import decode


class Contracts(unittest.TestCase):
    def test_direct_edges_only(self):
        self.assertEqual(verify.successors(100, 0x17ffffff), (96,))
        self.assertEqual(verify.successors(100, 0x54ffffc1), (104, 92))
        self.assertEqual(verify.successors(100, 0xb4000040), (104, 108))
        self.assertEqual(verify.successors(100, 0x36800048), (104, 108))
        for opcode in (0xd65f03c0, 0xd61f0020, 0x94000001, 0xd4000001):
            with self.subTest(opcode=opcode), self.assertRaisesRegex(ValueError, "call, indirect"):
                verify.successors(100, opcode)

    def test_escape(self):
        with self.assertRaisesRegex(ValueError, "escaped"):
            verify.reachable({0: (4, 8), 4: (0,)}, 0)

    def test_no_partial_monitor(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)/"hmp.txt"
            p.write_text("X00=1 X00=2")
            with self.assertRaisesRegex(ValueError, "duplicated monitor"):
                verify.hmp(p)

    def test_wire(self):
        data = faults.record(0x12345000)
        self.assertEqual(len(data), 25)
        self.assertEqual(data[18:22], struct.pack("<I", faults.LABEL))
        self.assertEqual(data[22:], struct.pack(">HB", crc_hqx(data[:22], 0xffff), 0x30))


@unittest.skipUnless(pin.MACH.is_file(), "local CI 52109868284 kernel required")
class Linked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.offsets, cls.cold, _, _ = prelog.material(pin.MACH, pin.KERNEL, False)
        cls.code, _ = verify.assemble()

    def test_gate_changes(self):
        verify.flow(self.offsets, self.cold, self.code)
        for pos, word, reason in ((0x24c, 0xd503201f, "missing walk"),
                                  (0x290, 0xd503201f, "missing walk"),
                                  (0x418, 0xd503201f, "store, barrier"),
                                  (0x424, 0xd503201f, "missing walk"),
                                  (0x460, 0x14000001, "nonterminal WFE")):
            changed = bytearray(self.code)
            struct.pack_into("<I", changed, pos, word)
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, reason):
                verify.flow(self.offsets, self.cold, changed)

    def test_unchecked_pixel_edge(self):
        # Add a second way to the pixel store, leaving the original one intact.
        changed = bytearray(self.code)
        struct.pack_into("<I", changed, 0x154, 0x54000000 | ((verify.PIXEL-0x154)//4 << 5))
        with self.assertRaisesRegex(ValueError, "pixel reachable without gate"):
            verify.flow(self.offsets, self.cold, changed)

    def test_barrier(self):
        cold = dict(self.cold)
        cold[self.offsets["_opd_bootstrap_log"]-4] = 0xd503201f
        with self.assertRaisesRegex(ValueError, "entry extents"):
            verify.flow(self.offsets, cold, self.code)

    def test_first_and_last_readback(self):
        r, _, plane, tables = faults.inputs()
        good, data, n = faults.predict("control", r, plane, tables)
        rejected, same, count = faults.predict("last_yellow_readback", r, plane, tables)
        self.assertEqual((n, count), (9216, 9216))
        self.assertEqual(good, rejected)
        self.assertEqual(data, same)
        partial, _, stops = faults.predict("first_yellow_readback", r, plane, tables)
        self.assertEqual(stops, 37)
        self.assertNotEqual(partial, good)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"probe.bgrx"
            path.write_bytes(rejected)
            report = decode.inspect(path, faults.LABEL)
            self.assertEqual(report["entry"]["bootstrap_pagetables"], r["root"])
            self.assertFalse(report["execution_independently_verified"])
            path.write_bytes(partial)
            with self.assertRaises(ValueError):
                decode.inspect(path, faults.LABEL)


if __name__ == "__main__":
    unittest.main()
