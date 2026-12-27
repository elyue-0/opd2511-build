"""Mutation checks against fresh virtual SGI and WFI observations."""
import unittest

from platform_irq import idle


class IdleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = idle.run()["irq"]["trace"]

    def test_missing_or_misdirected_sgi(self):
        for trace in (self.trace[:42] + self.trace[43:],
                      [line.replace("targetlist 0x1", "targetlist 0x2") for line in self.trace],
                      [line.replace("pending SGI 0", "pending SGI 1") for line in self.trace]):
            with self.assertRaisesRegex(ValueError, "SGI0"):
                idle.verify(trace)

    def test_pending_order(self):
        reversed_pair = self.trace.copy()
        reversed_pair[47], reversed_pair[48] = reversed_pair[48], reversed_pair[47]
        with self.assertRaisesRegex(ValueError, "masked wake"):
            idle.verify(reversed_pair)

    def test_wrong_timer_eoi(self):
        changed = self.trace.copy()
        changed[-1] = changed[-1].replace("0x1b", "0x0")
        with self.assertRaisesRegex(ValueError, "IRQ sequence"):
            idle.verify(changed)


if __name__ == "__main__":
    unittest.main()
