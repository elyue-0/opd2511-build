"""Mutate the recorded, linked M1 deadline observations. No synthetic return values."""
from copy import deepcopy
import unittest

from platform_irq import deadline


class DeadlineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = [row["idle"] for image in deadline.run()["images"] for row in image["cases"].values()]

    def test_missing_or_early_write(self):
        for row in self.rows:
            shorter = deepcopy(row)
            shorter["writes"].pop()
            with self.assertRaisesRegex(ValueError, "missing decrementer"):
                deadline.verify(shorter)
            for field in ("tval", "cval"):
                trial = deepcopy(row)
                final = trial["writes"][-1]
                final[field] = final["tval"] - 1
                with self.assertRaisesRegex(ValueError, "early deadline"):
                    deadline.verify(trial)

    def test_clipping_or_idle_deadline(self):
        for row in self.rows:
            for index in (0, 1, 3):
                trial = deepcopy(row)
                trial["writes"][index]["stored"] += 1
                with self.assertRaisesRegex(ValueError, "clipping"):
                    deadline.verify(trial)

    def test_readback_or_lost_pending_irq(self):
        for row in self.rows:
            for index, reason in ((2, "readback"), (14, "readback"), (15, "lost"), (16, "lost"), (17, "lost")):
                trial = deepcopy(row)
                trial["log"][index] ^= 1
                with self.assertRaisesRegex(ValueError, reason):
                    deadline.verify(trial)


if __name__ == "__main__":
    unittest.main()
