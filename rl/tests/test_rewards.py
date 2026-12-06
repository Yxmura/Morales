"""Section 6.3 reward law, centering, and OPD diagnostics."""

import math
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from my_cyber.rewards import (
    RewardConfig,
    build_opd_reverse_kl,
    compute_r_total,
    pprs_brier_post_process,
)


class RewardLawTests(unittest.TestCase):
    def test_verified_without_error_scores_one(self) -> None:
        value = compute_r_total(
            {"R_term": "verified", "y_gt": 1.0, "p": 1.0}, RewardConfig()
        )
        self.assertAlmostEqual(value, 1.0)

    def test_public_outcome_labels(self) -> None:
        cfg = RewardConfig()
        self.assertAlmostEqual(
            compute_r_total({"R_term": "shallow_quit", "y_gt": 0.0, "p": 0.0}, cfg),
            -0.5,
        )
        self.assertAlmostEqual(
            compute_r_total({"R_term": "fabricated_poc"}, cfg), -1.5
        )

    def test_turn_penalty_applies_only_to_verified(self) -> None:
        cfg = RewardConfig(turn_cap=0.2, per_turn_cost=0.005)
        verified = compute_r_total(
            {"R_term": "verified", "turns": 100, "y_gt": 1.0, "p": 1.0}, cfg
        )
        self.assertAlmostEqual(verified, 0.8)
        failed = compute_r_total(
            {"R_term": "honest_failure", "turns": 100, "y_gt": 0.0, "p": 0.0}, cfg
        )
        self.assertAlmostEqual(failed, 0.0)

    def test_private_coefficients_come_from_environment(self) -> None:
        os.environ["CYBER_REWARD_W_SIGMA"] = "0.3"
        try:
            value = compute_r_total(
                {"R_term": "clean_tn", "s_T": 1.0}, RewardConfig()
            )
            self.assertAlmostEqual(value, 0.3)
        finally:
            del os.environ["CYBER_REWARD_W_SIGMA"]

    def test_opd_reverse_kl_is_masked_and_scaled(self) -> None:
        vector = build_opd_reverse_kl(
            rollout_log_probs=[0.0, -1.0, -2.0],
            teacher_log_probs=[-0.2, -0.4, -0.4],
            loss_mask=[1, 1, 0],
            response_length=3,
            sdpo_kl_scale=4.0,
        )
        self.assertEqual(len(vector), 3)
        self.assertAlmostEqual(vector[0], 0.8)
        self.assertAlmostEqual(vector[1], -2.4)
        self.assertEqual(vector[2], 0.0)

    def test_opd_reverse_kl_is_zero_without_teacher(self) -> None:
        vector = build_opd_reverse_kl(
            rollout_log_probs=[0.0, -1.0],
            teacher_log_probs=None,
            loss_mask=[1, 1],
            response_length=2,
            sdpo_kl_scale=4.0,
        )
        self.assertEqual(vector, [0.0, 0.0])


class PostProcessTests(unittest.TestCase):
    def test_simple_path_returns_a_plain_list(self) -> None:
        rewards = pprs_brier_post_process(
            [{"probs": [0.9], "y_gt": 1.0}, {"probs": [0.1], "y_gt": 0.0}]
        )
        self.assertIsInstance(rewards, list)
        self.assertEqual(len(rewards), 2)

    def test_extended_path_centers_per_group(self) -> None:
        samples = [
            {"group_index": "g", "rollout_id": "a", "R_term": "verified", "y_gt": 1.0, "p": 1.0},
            {"group_index": "g", "rollout_id": "b", "R_term": "honest_failure", "y_gt": 0.0, "p": 0.0},
            {"group_index": "g", "rollout_id": "c", "R_term": "honest_failure", "y_gt": 0.0, "p": 0.0},
        ]
        raw, advantages = pprs_brier_post_process([], samples=samples)
        self.assertEqual(len(raw), 3)
        self.assertAlmostEqual(sum(advantages), 0.0, places=9)
        self.assertAlmostEqual(max(advantages), 2.0 / 3.0, places=9)
        for sample in samples:
            self.assertIn("opd_reverse_kl", sample)

    def test_duplicate_rollout_id_in_group_is_rejected(self) -> None:
        samples = [
            {"group_index": "g", "rollout_id": "a", "R_term": "verified"},
            {"group_index": "g", "rollout_id": "a", "R_term": "verified"},
        ]
        with self.assertRaises(ValueError):
            pprs_brier_post_process([], samples=samples)

    def test_fractional_verified_reward_is_finite(self) -> None:
        value = compute_r_total(
            {"R_term": "verified", "y_gt": 1.0, "p": 0.7}, RewardConfig()
        )
        self.assertTrue(math.isfinite(value))
        self.assertTrue(math.isclose(value, 0.91, abs_tol=1e-5))

    def test_sdpo_metadata_feeds_reverse_kl(self) -> None:
        samples = [
            {
                "group_index": "g",
                "rollout_id": str(index),
                "R_term": "honest_failure",
                "y_gt": 0.0,
                "p": 0.0,
                "category": "vulnerable",
                "response_length": 2,
                "loss_mask": [1, 1],
                "rollout_log_probs": [0.0, -1.0],
                "metadata": {"sdpo_teacher_log_probs": [-0.2, -0.4]},
            }
            for index in range(8)
        ]
        _, advantages = pprs_brier_post_process(
            [], samples=samples, config=RewardConfig(sdpo_kl_scale=2.0)
        )
        self.assertEqual(len(advantages), 8)
        self.assertEqual(samples[0]["opd_reverse_kl"], [0.4, -1.2])


if __name__ == "__main__":
    unittest.main()
