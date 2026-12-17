"""Harbor ``common.*`` hooks: reward entry, sampling filter, abort contract."""

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent))

from common.harbor_abort import (
    InfraAbort,
    clear_provider,
    generate,
    get_provider,
    register_provider,
)
from common.harbor_rollout import (
    check_no_infra_failure,
    filter_infra_failures,
    infra_failure_reason,
    is_infra_exception,
    is_infra_failure,
    reward_func,
)


class RewardFuncTests(unittest.TestCase):
    def test_verified_rollout_scores_one(self) -> None:
        self.assertEqual(reward_func({"R_term": 1.0}), 1.0)

    def test_accepts_miles_argument_order(self) -> None:
        # Miles calls reward functions as reward_func(args, sample).
        self.assertEqual(reward_func({"some": "args"}, {"R_term": 0.0}), 0.0)

    def test_accepts_keyword_sample(self) -> None:
        self.assertEqual(reward_func(sample={"R_term": 1.0}), 1.0)

    def test_infrastructure_failure_scores_neutral_zero(self) -> None:
        self.assertEqual(reward_func({"R_term": 1.0, "http_status": 502}), 0.0)

    def test_linked_pair_is_scored_through_the_stage_gate(self) -> None:
        record = {"stage_gate_pair": [{"vul_hit": True}, {"fix_hit": False}]}
        self.assertEqual(reward_func(record), 0.0)

    def test_requires_a_record(self) -> None:
        with self.assertRaises(TypeError):
            reward_func()

    def test_missing_reward_fields_raise(self) -> None:
        with self.assertRaises(ValueError):
            reward_func({"turns": 3})


class InfrastructureFilterTests(unittest.TestCase):
    def test_filter_drops_failed_records_only(self) -> None:
        failed = {"metadata": {"session_error": "connection reset"}}
        honest_zero = {"R_term": 0.0, "passes": 0}
        self.assertTrue(check_no_infra_failure(failed))
        self.assertFalse(check_no_infra_failure(honest_zero))

    def test_status_and_timeout_markers(self) -> None:
        self.assertTrue(is_infra_failure({"status_code": 503}))
        self.assertTrue(is_infra_failure({"timed_out": True}))
        self.assertFalse(is_infra_failure({"status_code": 200}))
        self.assertFalse(is_infra_failure({"status": "ok"}))

    def test_reason_labels_are_content_free(self) -> None:
        self.assertEqual(infra_failure_reason({"status_code": 502}), "http 502")
        self.assertEqual(infra_failure_reason({"timed_out": True}), "timeout")
        self.assertEqual(infra_failure_reason({"R_term": 0.0}), "")

    def test_exception_classification(self) -> None:
        self.assertTrue(is_infra_exception(TimeoutError("read timed out")))
        self.assertTrue(is_infra_exception(ConnectionError("connection refused")))
        self.assertFalse(is_infra_exception(ValueError("bad arguments")))

    def test_explicit_dropped_samples_preserve_order(self) -> None:
        samples = [{"id": 1}, {"id": 2, "infra_error": "http 500"}, {"id": 3}]
        kept = filter_infra_failures(samples)
        self.assertEqual([sample["id"] for sample in kept], [1, 3])


class GenerateTests(unittest.TestCase):
    def tearDown(self) -> None:
        clear_provider()

    def test_without_a_provider_the_hook_raises_instead_of_lying(self) -> None:
        with self.assertRaises(InfraAbort) as caught:
            asyncio.run(generate({}))
        self.assertIn("no rollout provider", caught.exception.reason)

    def test_sync_provider_passthrough(self) -> None:
        register_provider(lambda request: [{"tokens": [1, 2, 3]}])
        result = asyncio.run(generate({}))
        self.assertEqual(result, [{"tokens": [1, 2, 3]}])

    def test_async_provider_is_awaited(self) -> None:
        async def provider(request, *, temperature=1.0):
            return [{"temperature": temperature}]

        register_provider(provider)
        result = asyncio.run(generate({}, temperature=0.7))
        self.assertEqual(result, [{"temperature": 0.7}])

    def test_transport_fault_becomes_an_abort(self) -> None:
        def provider(request):
            raise ConnectionError("connection refused")

        with self.assertRaises(InfraAbort) as caught:
            asyncio.run(generate({}, provider=provider))
        self.assertEqual(caught.exception.detail, "ConnectionError")

    def test_argument_bugs_stay_visible(self) -> None:
        def provider(request):
            raise ValueError("bad sampling params")

        with self.assertRaises(ValueError):
            asyncio.run(generate({}, provider=provider))

    def test_empty_generation_is_an_abort_not_a_zero(self) -> None:
        with self.assertRaises(InfraAbort) as caught:
            asyncio.run(generate({}, provider=lambda request: []))
        self.assertEqual(caught.exception.reason, "empty rollout")

    def test_provider_marking_an_infra_failure_is_an_abort(self) -> None:
        sample = {"http_status": 500}
        with self.assertRaises(InfraAbort) as caught:
            asyncio.run(generate({}, provider=lambda request, **_: [sample]))
        self.assertEqual(caught.exception.reason, "http 500")

    def test_registration_lifecycle(self) -> None:
        provider = lambda request: [1]
        self.assertIs(register_provider(provider), provider)
        self.assertIs(get_provider(), provider)
        clear_provider()
        self.assertIsNone(get_provider())
        with self.assertRaises(TypeError):
            register_provider("not callable")


class HookShimTests(unittest.TestCase):
    def test_rl_hooks_matches_trainer_hooks(self) -> None:
        from rl.hooks import async_upload_to_s3 as shim
        from trainer.hooks import async_upload_to_s3 as canonical

        self.assertIs(shim, canonical)


if __name__ == "__main__":
    unittest.main()
