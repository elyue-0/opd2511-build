"""No guest required. Check both import orders in fresh interpreters."""
from pathlib import Path
import subprocess
import sys
import unittest


class ImportOrder(unittest.TestCase):
    def test_script_and_package(self):
        old = 'from entry_telemetry import tcg'
        new = 'from board_timing import isolated; from pid1_trace import test_el0'
        guard = """
from pathlib import Path
assert tcg.probe.PAGE == 4096
assert test_el0.RSP is isolated.RSP
assert Path(tcg.RSP.request.__code__.co_filename).samefile(isolated.RSP.request.__code__.co_filename)
"""
        for order in ((old, new), (new, old)):
            with self.subTest(first=order[0]):
                subprocess.run([sys.executable, '-B', '-c', '\n'.join(order) + guard],
                               cwd=Path(__file__).resolve().parents[1], check=True, timeout=15)
