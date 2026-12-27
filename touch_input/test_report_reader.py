"""Synthetic frames only. No HID transport or device delivery."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from .report_reader import ReportReader
from .test_input import prepare, compile_host


class TestReportReader(unittest.TestCase):
    def test_synthetic_trace(self):
        frames = ("0 2 1 23999 0 10 0 33919\n90 1 1 23999 0\n"
                  "90 0\n90 1 10 23999 33919\n90 0\n90 0\n")
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            prepare(tmp)
            rows = subprocess.check_output([compile_host(tmp), "--synthetic-trace"],
                                           input=frames, text=True).splitlines()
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
