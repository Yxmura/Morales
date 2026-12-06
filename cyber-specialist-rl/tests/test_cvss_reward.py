"""A verifier-stamped CVSS penalty is applied before centering."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from my_cyber.rewards import pprs_brier_post_process  # noqa: E402


def sample(penalty=None) -> dict:
    item = {
        "group_index": "g",
        "rollout_id": "a",
        "R_term": "verified",
        "y_gt": 1.0,
        "p": 1.0,
    }
    if penalty is not None:
        item["metadata"] = {"cvss4_penalty": penalty}
    return item


class CvssRewardTests(unittest.TestCase):
    def test_penalty_is_subtracted(self) -> None:
        raw, _ = pprs_brier_post_process([], samples=[sample(0.15)])
        self.assertAlmostEqual(raw[0], 0.85)

    def test_absent_penalty_leaves_the_reward_alone(self) -> None:
        raw, _ = pprs_brier_post_process([], samples=[sample()])
        self.assertAlmostEqual(raw[0], 1.0)

    def test_penalty_is_bounded(self) -> None:
        for bad in (0.3, -0.01):
            with self.assertRaises(ValueError):
                pprs_brier_post_process([], samples=[sample(bad)])


if __name__ == "__main__":
    unittest.main()
