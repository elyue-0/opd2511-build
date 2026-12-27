"""Mutation checks use one freshly recorded virtual controller trace."""
import unittest

from platform_irq import delivery


class TraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = delivery.run()
        cls.negative = result["truncated"]["trace"]
        cls.positive = result["irq"]["trace"]

    def test_no_write_on_truncation(self):
        write = next(s for s in self.positive if "_write " in s)
        with self.assertRaisesRegex(ValueError, "only a distributor ID"):
            delivery.verify_trace(self.negative + [write], False)

    def test_no_access_before_selection(self):
        swapped = self.positive.copy()
        swapped[1], swapped[4] = swapped[4], swapped[1]
        with self.assertRaisesRegex(ValueError, "before selection"):
            delivery.verify_trace(swapped, True)

    def test_write_value(self):
        bad = [line.replace("data 0x8000001 ", "data 0x8000000 ") if "_write " in line else line
               for line in self.positive]
        self.assertNotEqual(bad, self.positive)
        with self.assertRaisesRegex(ValueError, "write sequence"):
            delivery.verify_trace(bad, True)

    def test_error_instead_of_read(self):
        bad = self.positive.copy()
        bad[3] = bad[3].replace("dist_read ", "dist_badread ")
        with self.assertRaisesRegex(ValueError, "unexpected GIC access"):
            delivery.verify_trace(bad, True)

    def test_wrong_interrupt_or_missing_eoi(self):
        for trace in (self.positive[:-1], self.positive + self.positive[-1:],
                      [line.replace("value 0x1b", "value 0x1e") for line in self.positive]):
            with self.assertRaisesRegex(ValueError, "IRQ sequence"):
                delivery.verify_trace(trace, True)


if __name__ == "__main__":
    unittest.main()
