"""Mutate the recorded, linked M1 deadline observations. No synthetic return values."""
from copy import deepcopy
import json
from pathlib import Path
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

    def test_reject_real_host_delay_regression(self):
        # Recorded in a separate run with a 20 ms host-only stall before
        # the fourth MSR. The original T5 traceback had no register dump.
        path = Path(__file__).with_name("tval_host_delay.json")
        data = deadline.mem.sealed(path, "81887e591fba3eaf6a6b2b327b73acea475eeba28d8f2205f4b127f84176f695")
        failed = json.loads(data)
        self.assertEqual(failed["reason"], "idle deadline")
        with self.assertRaisesRegex(ValueError, "idle deadline, CVAL lead -197457 ticks.*7653/397110"):
            deadline.verify(failed["record"])

    def test_late_write_or_equal_cval(self):
        for row in self.rows:
            trial = deepcopy(row)
            writes = trial["writes"]
            writes[0]["cval"] = writes[1]["sample"] + writes[0]["tval"] + 1
            with self.assertRaisesRegex(ValueError, "write order"):
                deadline.verify(trial)
            trial = deepcopy(row)
            log = trial["log"]
            trial["writes"][3]["cval"] = log[9] = log[16] = log[5]
            with self.assertRaisesRegex(ValueError, "idle deadline, CVAL lead 0 ticks"):
                deadline.verify(trial)
            for index in (9, 10, 11, 18):
                trial = deepcopy(row)
                trial["log"][index] ^= 1
                with self.assertRaisesRegex(ValueError, "idle deadline"):
                    deadline.verify(trial)


if __name__ == "__main__":
    unittest.main()
