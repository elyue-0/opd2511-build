"""Pure layout controls and optional original capture replay."""
import os
import unittest

from . import exec_environment as env


class Controls(unittest.TestCase):
    def test_every_instruction_position_matters(self):
        original = [(0xf94017e1, 0xaa1303e0, 0xaa1403e2),
                    (0xa903d7f4, 0xa904ffff, 0x9100e3e1, 0xaa1303e0),
                    (0xf94006ea, 0xf900066a, 0xf9400aea, 0xf9000a6a)]
        self.assertTrue(env.shape(*original)["envp_input_null"])
        for i, group in enumerate(original):
            for j in range(len(group)):
                incomplete = original.copy()
                incomplete[i] = group[:j]+group[j+1:]
                with self.subTest(group=i, removed=j), self.assertRaises(ValueError):
                    env.shape(*incomplete)

    def test_unreviewed_prefix_rejected(self):
        with self.assertRaisesRegex(ValueError, "unreviewed argument ABI"):
            env.compiled(b"", {env.INIT: env.historical.LINK})


@unittest.skipUnless(os.getenv("OPD_PID1_PAIR") == "1", "requires two sealed EL1 traces")
class Originals(unittest.TestCase):
    def test_arguments_are_separate_from_runtime(self):
        result = env.review()
        self.assertTrue(result["observed_at_both"]["x3_nonzero_at_entry"])
        self.assertTrue(result["static_call_contract"]["envp_input_null"])
        self.assertFalse(result["direct_observation_of_exec_block"])
        self.assertFalse(result["user_pages_read"])
        for k in ("delivered_environment", "argv_count", "env_count", "apple_count"):
            self.assertIsNone(result[k])


if __name__ == "__main__":
    unittest.main()
