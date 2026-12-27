"""Synthetic frames only. No HID transport or device delivery."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from .report_reader import ReportReader, parse
from .test_input import prepare, compile_host


class TestReportReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        tmp = Path(scratch.name)
        prepare(tmp)
        cls.exe = compile_host(tmp)

    def trace(self, frames):
        return subprocess.check_output([self.exe, "--synthetic-trace"],
                                       input=frames, text=True).splitlines()

    def test_receipts(self):
        result = subprocess.check_output([self.exe, "--delivery"], text=True)
        self.assertIn("4 orientations, 32 attempts", result)

    def test_synthetic_trace(self):
        frames = ("0 2 1 23999 0 10 0 33919\n90 1 1 23999 0\n"
                  "90 0\n90 1 10 23999 33919\n90 0\n90 0\n")
        rows = self.trace(frames)
        self.assertEqual(rows[-1], "-")
        for source in (1, 2):
            reader = ReportReader(bytes.fromhex(rows[0]))
            self.assertEqual(reader.layout.length, 62)
            reports = [(bytes.fromhex(line.split()[source]), int(line.split()[0]))
                       for line in rows[1:-1]]
            first = reader.accept(*reports[0])
            self.assertEqual([e.pixel for e in first], [(0, 0), (3391, 2399)])
            for index, value in ((0, 4), (1, 1), (2, 0), (2, 11), (4, 128),
                                 (8, 1), (13, 1), (61, 11)):
                invalid = bytearray(reports[0][0])
                invalid[index] = value
                with self.assertRaises(ValueError):
                    reader.accept(invalid, 0)
                self.assertEqual(reader.active, (1, 10))
            with self.assertRaises(ValueError):
                reader.accept(*reports[2])
            self.assertEqual(reader.active, (1, 10))
            moved = reader.accept(*reports[1])
            self.assertEqual([(e.identifier, e.phase) for e in moved], [(10, "up"), (1, "hold")])
            self.assertEqual(reader.active, (1,))
            reader.accept(*reports[2])
            self.assertFalse(reader.active)
            reused, = reader.accept(*reports[3])
            self.assertEqual((reused.identifier, reused.phase, reused.pixel), (10, "down", (2399, 3391)))
            reader.accept(*reports[4])
            self.assertFalse(reader.active)

    def test_full_turnover_and_rotation(self):
        odd, even = list(range(1, 11, 2)), list(range(10, 0, -2))
        full = [3, 6, 2, 5, 9, 4, 7, 8, 1, 10]

        def line(angle, ids, move=0):
            points = [f"{i} {23999 if i != move else 0} 0" for i in ids]
            return " ".join([str(angle), str(len(ids)), *points]) + "\n"

        for degrees, corner in zip((0, 90, 180, 270), ((0, 0), (2399, 0), (3391, 2399), (0, 3391))):
            nxt = (degrees + 90) % 360
            rows = self.trace(line(degrees, odd) + line(nxt, even) + line(nxt, full, 2)
                              + line(nxt, [], 0) + line(nxt, [2]) + line(nxt, []))
            self.assertEqual(len(rows), 7)
            self.assertEqual([int(r.split()[0]) for r in rows[1:]], [degrees]*4 + [nxt]*2)
            for source in (1, 2):
                with self.subTest(angle=degrees, source=source):
                    reader = ReportReader(bytes.fromhex(rows[0]))
                    def accept(index):
                        fields = rows[index].split()
                        return reader.accept(bytes.fromhex(fields[source]), int(fields[0]))
                    self.assertEqual([e.pixel for e in accept(1)], [corner]*5)
                    swap = accept(2)
                    self.assertEqual([(e.identifier, e.phase) for e in swap],
                                     [(i, "up") for i in odd] + [(i, "down") for i in even])
                    self.assertEqual(reader.active, tuple(even))
                    all_ten = accept(3)
                    order = [i for group in (even, odd) for i in full if i in group]
                    self.assertEqual([(e.slot, e.identifier, e.phase) for e in all_ten],
                                     [(slot, i, "move" if i == 2 else "hold" if i in even else "down")
                                      for slot, i in enumerate(order)])
                    self.assertEqual([(e.identifier, e.phase, e.logical) for e in accept(4)],
                                     [(e.identifier, "up", e.logical) for e in all_ten])
                    self.assertFalse(reader.active)
                    self.assertEqual(accept(5)[0].phase, "down")
                    self.assertEqual(accept(6)[0].phase, "up")
                    self.assertFalse(reader.active)

    def test_descriptor_and_partial_transitions(self):
        rows = self.trace("0 2 1 100 100 7 200 200\n0 2 7 2010 2010 1 1010 1010\n0 0\n")
        descriptor = bytes.fromhex(rows[0])
        self.assertEqual((len(descriptor), parse(descriptor).length), (632, 62))
        for n in range(len(descriptor)):
            with self.assertRaises(ValueError):
                parse(descriptor[:n])
        for original, changed in (("8503", "8501"), ("0947", "0942"), ("26ff7f", "26ffff"),
                                  ("0954", "0951"), ("8103", "8102")):
            broken = descriptor.replace(bytes.fromhex(original), bytes.fromhex(changed), 1)
            self.assertNotEqual(descriptor, broken)
            with self.assertRaises(ValueError):
                parse(broken)
        for source in (1, 2):
            r = ReportReader(descriptor)
            start, moving, up = (bytes.fromhex(row.split()[source]) for row in rows[1:])
            r.accept(start, 0)
            # A late error in the second slot must also roll back the first move.
            bad = bytearray(moving)
            bad[8] = bad[2]
            missing = moving[:7] + bytes(54) + b"\x01"
            for data, rotation in ((bad, 0), (missing, 0), (moving, 45), (moving, 180),
                                   (up, 0), (moving[:-1], 0), (moving+b"\0", 0)):
                with self.assertRaises(ValueError):
                    r.accept(data, rotation)
                self.assertEqual(r.active, (1, 7))
            self.assertEqual([e.phase for e in r.accept(start, 0)], ["hold", "hold"])
            self.assertEqual([e.phase for e in r.accept(moving, 0)], ["move", "move"])
            self.assertEqual([e.phase for e in r.accept(up, 0)], ["up", "up"])
            with self.assertRaises(ValueError):
                r.accept(up, 0)
            self.assertFalse(r.active)
