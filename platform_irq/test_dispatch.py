"""Check that altered IRQ evidence is rejected, using a fresh M1 trace."""
from copy import deepcopy
import unittest

from platform_irq import dispatch


class DispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = [row for image in dispatch.run()["images"] for row in image["cases"].values()]

    def test_preemption_and_counts(self):
        for row in self.rows:
            for key in ("levels", "stats", "irq_counts"):
                for i in range(len(row[key])):
                    changed = deepcopy(row)
                    changed[key][i] ^= 1
                    with self.assertRaisesRegex(ValueError, "preemption"):
                        dispatch.check_result(changed)

    def test_wrong_rearm(self):
        for row in self.rows:
            for key in ("new_pop", "new_cval", "rearm"):
                changed = deepcopy(row)
                changed[key] = 0
                with self.assertRaisesRegex(ValueError, "rearm delay"):
                    dispatch.check_result(changed)

    def test_wrong_irq(self):
        for row in self.rows:
            for i in (42, 43, 45, 46):
                changed = deepcopy(row)
                changed["trace"][i] = changed["trace"][i].replace("value 0x", "value 0xf")
                with self.assertRaisesRegex(ValueError, "IRQ"):
                    dispatch.check_result(changed)

    def test_expiry_and_context(self):
        for row in self.rows:
            changed = deepcopy(row)
            changed["deadline"]["log"][19] = row["deadline"]["log"][10]
            with self.assertRaisesRegex(ValueError, "queue not due"):
                dispatch.check_result(changed)
            for key in ("spsr", "elr"):
                changed = deepcopy(row)
                changed[key] ^= 4
                with self.assertRaisesRegex(ValueError, "witness"):
                    dispatch.check_result(changed)


if __name__ == "__main__":
    unittest.main()
