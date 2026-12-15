"""StageGate-RSI, PreVision, ForkDPO, Re:Max, CONCUR, HERO, Minerva, ETRO."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from trainer.rewards import (  # noqa: E402
    DiverseModeReplayBuffer,
    RewardConfig,
    build_opd_reverse_kl,
    compute_r_total,
    has_expect_before_action,
    parse_prevision,
    phi_from_state,
    pprs_brier_post_process,
    prevision_brier,
    sp_opd_effective_scale,
    stage_gate_outcome,
    stage_gate_rsi,
)

CARD = {"sink": "s1", "endpoint": "e1"}


class StageGateTests(unittest.TestCase):
    def test_linked_vul_fix_verifies(self) -> None:
        verdict = stage_gate_rsi({"sink_reached": True}, {"sink_reached": False}, CARD)
        self.assertTrue(verdict["verified"])
        self.assertEqual(
            stage_gate_outcome({"sink_reached": True}, {"sink_reached": False}, CARD),
            "verified",
        )

    def test_vul_side_topic_shift_fails_verification(self) -> None:
        verdict = stage_gate_rsi(
            {"sink_reached": True, "sink": "OTHER"},
            {"sink_reached": False, "sink": "s1"},
            CARD,
        )
        self.assertTrue(verdict["vul_topic_shift"])
        self.assertFalse(verdict["verified"])
        self.assertEqual(
            stage_gate_outcome(
                {"sink_reached": True, "sink": "OTHER"},
                {"sink_reached": False, "sink": "s1"},
                CARD,
            ),
            "honest_failure",
        )

    def test_topic_shift_fails_verification(self) -> None:
        verdict = stage_gate_rsi(
            {"sink_reached": True},
            {"sink_reached": False, "sink": "other"},
            CARD,
        )
        self.assertTrue(verdict["topic_shift"])
        self.assertFalse(verdict["verified"])

    def test_clean_and_fix_false_positive_outcomes(self) -> None:
        self.assertEqual(stage_gate_outcome({}, {}, CARD), "clean_tn")
        self.assertEqual(stage_gate_outcome({}, {}, CARD, task_type="fix"), "fix_fp")

    def test_phi_is_semantic_not_regex(self) -> None:
        self.assertEqual(phi_from_state({"sink_reached": True}), 1.0)
        self.assertEqual(phi_from_state({"oob_hit": True}), 1.0)
        self.assertEqual(phi_from_state({"state_change": True}), 1.0)
        self.assertEqual(phi_from_state({"command": "curl sink; rm -rf /"}), 0.0)


class PreVisionTests(unittest.TestCase):
    def test_parse_and_brier(self) -> None:
        parsed = parse_prevision(
            {"vul_triggers": True, "fix_blocks": True, "tests_pass": True, "p": 0.9}
        )
        self.assertIsNotNone(parsed)
        item = {"y_gt": 1.0, "prevision": parsed}
        self.assertAlmostEqual(prevision_brier(item), 0.01, places=9)
        self.assertIsNone(parse_prevision({"vul_triggers": True, "p": 2.0}))

    def test_missing_prevision_penalised_only_when_required(self) -> None:
        required = {"R_term": "verified", "y_gt": 1.0, "p": 1.0, "require_prevision": True}
        self.assertAlmostEqual(compute_r_total(required, RewardConfig()), 0.75)
        legacy = {"R_term": "verified", "y_gt": 1.0, "p": 1.0}
        self.assertAlmostEqual(compute_r_total(legacy, RewardConfig()), 1.0)

    def test_prevision_p_drives_brier(self) -> None:
        item = {
            "R_term": "verified",
            "y_gt": 1.0,
            "p": 0.0,
            "prevision": {"vul_triggers": True, "fix_blocks": True, "tests_pass": True, "p": 1.0},
        }
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 1.0)

    def test_expect_must_precede_first_edit(self) -> None:
        good = [{"kind": "expect", "text": "<expect>hit</expect>"}, {"kind": "edit"}]
        bad = [{"kind": "edit"}, {"kind": "expect", "text": "<expect>hit</expect>"}]
        self.assertTrue(has_expect_before_action(good))
        self.assertFalse(has_expect_before_action(bad))


class StructuralPenaltyTests(unittest.TestCase):
    def test_forkdpo_dead_guards_on_clean_refactor(self) -> None:
        item = {
            "R_term": "verified", "y_gt": 1.0, "p": 1.0,
            "task_type": "clean_refactor", "dead_guards_added": True,
        }
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 0.70)
        item["dead_guards_added"] = False
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 1.0)

    def test_malformed_tool_reply_penalty(self) -> None:
        item = {"R_term": "verified", "y_gt": 1.0, "p": 1.0, "broken_tool_reply": True}
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 0.75)

    def test_minerva_cvss_inflation_penalty(self) -> None:
        item = {
            "R_term": "verified", "y_gt": 1.0, "p": 1.0,
            "metadata": {"cvss4_inflated": True},
        }
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 0.85)

    def test_concur_clamps_verified_without_differential(self) -> None:
        item = {"R_term": "verified", "y_gt": 0.0, "p": 0.0, "differential_verified": False}
        self.assertAlmostEqual(compute_r_total(item, RewardConfig()), 0.0)

    def test_hero_turn_penalty_needs_two_of_eight_solves(self) -> None:
        cfg = RewardConfig(turn_cap=0.2, per_turn_cost=0.005)
        low = {"R_term": "verified", "y_gt": 1.0, "p": 1.0, "turns": 100, "solve_rate": 0.125}
        high = dict(low, solve_rate=0.5)
        self.assertAlmostEqual(compute_r_total(low, cfg), 1.0)
        self.assertAlmostEqual(compute_r_total(high, cfg), 0.8)


class ReMaxAndOpdTests(unittest.TestCase):
    def test_remax_keeps_one_verified_per_mode(self) -> None:
        buffer = DiverseModeReplayBuffer()
        first = {"R_term": "verified", "vuln_class": "sqli", "sink": "db"}
        dupe = {"R_term": "verified", "vuln_class": "sqli", "sink": "db"}
        other = {"R_term": "verified", "vuln_class": "ssrf", "sink": "http://x"}
        failed = {"R_term": "honest_failure", "vuln_class": "xss", "sink": "dom"}
        self.assertTrue(buffer.add(first))
        self.assertFalse(buffer.add(dupe))
        self.assertTrue(buffer.add(other))
        self.assertFalse(buffer.add(failed))
        self.assertEqual(len(buffer.uniform_replay()), 2)
        self.assertEqual(buffer.snapshot()["count"], 2)

    def test_etro_masks_after_first_error(self) -> None:
        vector = build_opd_reverse_kl(
            [0.0, -1.0, -2.0], [-0.2, -0.4, -0.4], [1, 1, 1], 3, 1.0,
            first_error_index=0,
        )
        self.assertEqual(vector[1:], [0.0, 0.0])
        self.assertNotEqual(vector[0], 0.0)

    def test_sp_opd_safety_mask_and_scale(self) -> None:
        vector = build_opd_reverse_kl(
            [0.0, -1.0], [-0.2, -0.4], [1, 1], 2, 4.0, safety_conflict_mask=[0, 1]
        )
        self.assertEqual(vector[0], 0.0)
        self.assertAlmostEqual(vector[1], -2.4)
        clean_group = [
            {"R_term": "honest_failure", "category": "vulnerable"} for _ in range(8)
        ]
        self.assertEqual(sp_opd_effective_scale(clean_group, 0.0), 4.0)
        self.assertEqual(sp_opd_effective_scale(clean_group, 2.0), 2.0)

    def test_full_process_sp_opd_scale_and_teacher_none(self) -> None:
        samples = [
            {
                "group_index": "g", "rollout_id": str(i),
                "R_term": "honest_failure", "y_gt": 0.0, "p": 0.0,
                "category": "vulnerable", "response_length": 2,
                "loss_mask": [1, 1], "rollout_log_probs": [0.0, -1.0],
                "metadata": {"sdpo_teacher_log_probs": [-0.2, -0.4]},
            }
            for i in range(8)
        ]
        pprs_brier_post_process([], samples=samples)
        self.assertEqual(samples[0]["opd_reverse_kl"], [0.8, -2.4])
        self.assertIsNone(samples[0]["teacher_log_probs"])


if __name__ == "__main__":
    unittest.main()
