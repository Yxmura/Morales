"""Pilot-Commit, inverse acceptance, FocalRL, two-tier SDPO splicing."""

import asyncio
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from trainer.rollout import (  # noqa: E402
    InverseAcceptanceController,
    RolloutConfig,
    SDPOHarborRolloutFn,
    SDPOSample,
    focalrl_is_step,
    inverse_acceptance_weight,
    plan_focal_recovery,
    plan_pilot_commit,
    select_pivotal_snapshot,
)


class FakeResponse:
    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class FakeTransport:
    def __init__(self, body):
        self._body = body
        self.calls = []

    async def post(self, url, json=None):
        self.calls.append((url, json))
        return FakeResponse(self._body)


def run(coro):
    return asyncio.run(coro)


class PilotCommitTests(unittest.TestCase):
    def test_evict_commit_hold(self) -> None:
        plan = plan_pilot_commit({"easy": 4, "mid": 2, "hard": 0})
        self.assertTrue(plan["easy"]["evicted"])
        self.assertEqual(plan["easy"]["target_g"], 0)
        self.assertEqual(plan["mid"]["target_g"], 8)
        self.assertTrue(plan["mid"]["committed"])
        self.assertEqual(plan["hard"]["target_g"], 4)

    def test_off_and_fallback_fix_g8(self) -> None:
        for kwargs in ({"mode": "off"}, {"dynamic_group_ok": False}):
            plan = plan_pilot_commit({"a": 4, "b": 0}, **kwargs)
            self.assertEqual(plan["a"]["target_g"], 8)
            self.assertEqual(plan["b"]["target_g"], 8)
            self.assertEqual(plan["a"]["oversampling_batch_size"], 20)

    def test_env_toggle_read_by_config(self) -> None:
        os.environ["PILOT_COMMIT_MODE"] = "off"
        try:
            self.assertEqual(RolloutConfig().pilot_commit_mode, "off")
        finally:
            del os.environ["PILOT_COMMIT_MODE"]


class InverseAcceptanceTests(unittest.TestCase):
    def test_weight_formula_and_controller(self) -> None:
        self.assertAlmostEqual(inverse_acceptance_weight(1.0, 2), 0.5)
        controller = InverseAcceptanceController()
        controller.record_accept("easy-task")
        weights = controller.weights({"easy-task": 1.0, "hard-task": 1.0})
        self.assertLess(weights["easy-task"], weights["hard-task"])
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        fn.inverse_acceptance.record_accept("t")
        self.assertAlmostEqual(fn.sampling_weights({"t": 2.0})["t"], 4.0 / 3.0)


class FocalRlTests(unittest.TestCase):
    def rollouts(self) -> list[dict]:
        return [
            {"rollout_id": "r1", "passes": 0, "turn_entropies": [0.1, 0.9, 0.2, 0.1]},
            {"rollout_id": "r2", "passes": 0, "turn_entropies": [0.5, 0.4, 0.3, 0.2]},
            {"rollout_id": "r3", "passes": 2, "turn_entropies": [9.0, 9.0, 9.0, 9.0]},
        ]

    def test_only_steps_25_and_45(self) -> None:
        self.assertTrue(focalrl_is_step(25))
        self.assertTrue(focalrl_is_step(45))
        self.assertFalse(focalrl_is_step(26))
        self.assertEqual(plan_focal_recovery(self.rollouts(), 26), [])

    def test_snapshot_before_decisive_turn_and_bounded_recovery(self) -> None:
        snapshot = select_pivotal_snapshot(self.rollouts()[0])
        self.assertEqual(snapshot["turn"], 1)
        plans = plan_focal_recovery(self.rollouts(), 25)
        self.assertEqual(len(plans), 2)  # only 0/4 vul rollouts
        self.assertTrue(all(p["max_turns"] <= 6 for p in plans))
        with self.assertRaises(ValueError):
            plan_focal_recovery(self.rollouts(), 25, max_turns=7)


class TierNormalizationTests(unittest.TestCase):
    def test_enum_and_alias_families_reach_tier2(self) -> None:
        from trainer.rollout import _teacher_tier_for_group
        from trainer.teacher_policy import TaskFamily

        for family in (TaskFamily.SSRF, "supply-chain", "TaskFamily.SSRF"):
            sample = SDPOSample(
                group_index="g", y_gt=1.0, passes=0, tokens=[1],
                response_length=1, rollout_id="r",
                metadata={
                    "family": family, "attempts": 8,
                    "tier1_attempted": True, "tier1_passes": 0,
                },
            )
            tier, model, allowed = _teacher_tier_for_group([sample])
            self.assertEqual((tier, model, allowed), ("tier2", "amazon/ergo-1.0", True), family)

    def test_blind_family_without_tier1_failure_denied_not_downgraded(self) -> None:
        from trainer.rollout import _teacher_tier_for_group

        sample = SDPOSample(
            group_index="a/b", y_gt=1.0, passes=0, tokens=[1],
            response_length=1, rollout_id="r",
            metadata={"family": "ssrf", "attempts": 8},
        )
        tier, _model, allowed = _teacher_tier_for_group([sample])
        self.assertEqual(tier, "none")
        self.assertFalse(allowed)

    def test_focal_handles_missing_ids_and_bad_passes(self) -> None:
        rollouts = [
            {"passes": 0, "turn_entropies": [0.9, 0.0, 0.1, 0.0]},
            {"passes": 0, "turn_entropies": [0.0, 0.9, 0.1, 0.0]},
            {"passes": "bad", "turn_entropies": [5.0, 5.0]},
        ]
        plans = plan_focal_recovery(rollouts, 25)
        self.assertEqual([p["snapshot_turn"] for p in plans], [0, 1])


class PilotWiringTests(unittest.TestCase):
    def test_call_applies_pilot_plan_and_records_accepts(self) -> None:
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=2, n_samples=1))
        results = run(
            fn(
                [[1], [2], [3]],
                group_ids=["easy", "mid", "hard"],
                pilot_passes={"easy": 4, "mid": 2, "hard": 0},
            )
        )
        self.assertEqual(len(results), 0 + 8 + 4)
        self.assertTrue(fn.last_pilot_plan["easy"]["evicted"])
        weights = fn.sampling_weights({"easy": 1.0, "mid": 1.0})
        self.assertLess(weights["easy"], weights["mid"])

    def test_call_mode_off_fixes_full_g(self) -> None:
        fn = SDPOHarborRolloutFn(
            RolloutConfig(max_new_tokens=2, n_samples=1, pilot_commit_mode="off")
        )
        results = run(
            fn([[1], [2]], group_ids=["a", "b"], pilot_passes={"a": 4, "b": 0})
        )
        self.assertEqual(len(results), 16)

    def test_focal_restore_executes_through_injected_fn(self) -> None:
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        rollouts = [{"rollout_id": "r1", "passes": 0, "turn_entropies": [0.9, 0.1]}]
        calls: list[tuple[str, int]] = []
        done = fn.restore_focal_snapshots(
            rollouts, 25, restore_fn=lambda sid, turn: calls.append((sid, turn))
        )
        self.assertEqual(calls, [("r1@turn0", 0)])
        self.assertTrue(done[0]["restored"])
        skipped = fn.restore_focal_snapshots(
            rollouts, 26, restore_fn=lambda sid, turn: calls.append((sid, turn))
        )
        self.assertEqual(skipped, [])
        self.assertEqual(len(calls), 1)

        def boom(sid, turn):
            raise RuntimeError("container gone")

        failed = fn.restore_focal_snapshots(rollouts, 45, restore_fn=boom)
        self.assertFalse(failed[0]["restored"])
        self.assertTrue(failed[0]["restore_reason"].startswith("restore_error"))


class TwoTierSdpoTests(unittest.TestCase):
    def make_sample(self, **overrides) -> SDPOSample:
        values = {
            "group_index": "g1", "y_gt": 1.0, "passes": 0,
            "tokens": [10, 11, 12], "response_length": 3,
            "rollout_id": "r1", "metadata": {},
        }
        values.update(overrides)
        return SDPOSample(**values)

    def splice(self, sample: SDPOSample, body=None):
        calls = {"provider": 0}

        async def provider(group_index, prompt_ids):
            calls["provider"] += 1
            return [7, 8]

        transport = FakeTransport(
            body or {"meta_info": {"input_token_logprobs": [None, -0.5, -0.4, -0.3, -0.2]}}
        )
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        records = run(
            fn._call_train([sample], privileged_hint_provider=provider, transport=transport)
        )
        return records, transport, calls

    def test_code_miss_uses_tier1_and_skips_leading_none(self) -> None:
        sample = self.make_sample(metadata={"family": "code"})
        records, transport, _ = self.splice(sample)
        self.assertEqual(records[0]["status"], "spliced")
        self.assertEqual(records[0]["teacher_tier"], "tier1")
        self.assertEqual(records[0]["teacher_model"], "deepseek-v4.1-flash-1214")
        self.assertEqual(sample.metadata["sdpo_teacher_log_probs"], [-0.4, -0.3, -0.2])
        self.assertIsNone(sample.teacher_log_probs)
        self.assertTrue(transport.calls[0][0].endswith("127.0.0.1:31000/generate"))

    def test_blind_ssrf_uses_tier2_openrouter_model(self) -> None:
        sample = self.make_sample(
            metadata={
                "family": "ssrf", "attempts": 8,
                "tier1_attempted": True, "tier1_passes": 0,
            }
        )
        records, _, _ = self.splice(sample)
        self.assertEqual(records[0]["teacher_tier"], "tier2")
        self.assertEqual(records[0]["teacher_model"], "amazon/ergo-1.0")

    def test_web_without_tier1_failure_is_denied(self) -> None:
        sample = self.make_sample(metadata={"family": "web", "attempts": 8})
        records, transport, calls = self.splice(sample)
        self.assertEqual(records[0]["status"], "unchanged")
        self.assertEqual(records[0]["reason"], "tier_denied")
        self.assertEqual(calls["provider"], 0)
        self.assertEqual(transport.calls, [])


if __name__ == "__main__":
    unittest.main()
