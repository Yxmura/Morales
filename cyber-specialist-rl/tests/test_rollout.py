"""SDPO rollout and teacher-logprob contract."""

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from my_cyber.rollout import (
    ModelFreeSampler,
    RolloutConfig,
    SDPOHarborRolloutFn,
    SDPOSample,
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


def run(coroutine):
    return asyncio.run(coroutine)


class SpliceTests(unittest.TestCase):
    def test_token_id_splicing_masks_prompt(self) -> None:
        fn = SDPOHarborRolloutFn(
            RolloutConfig(max_new_tokens=3, separator_ids=(99,))
        )
        results = run(fn([[1, 2]]))
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.input_ids[:3], (1, 2, 99))
        self.assertEqual(result.labels[:3], (-100, -100, -100))
        self.assertEqual(len(result.labels), len(result.input_ids))
        self.assertIsNone(result.teacher_log_probs)

    def test_rejects_privileged_context(self) -> None:
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        with self.assertRaises(ValueError):
            run(fn([[1]], privileged_answer="secret"))

    def test_model_free_sampler_respects_requested_length(self) -> None:
        sampler = ModelFreeSampler(vocab_size=1000)
        self.assertEqual(len(sampler([1, 2, 3], max_new_tokens=64, seed=0)), 64)


class TrainContractTests(unittest.TestCase):
    def make_sample(self, **overrides) -> SDPOSample:
        values = {
            "group_index": "g1",
            "y_gt": 1.0,
            "passes": 0,
            "tokens": [10, 11, 12],
            "response_length": 3,
            "rollout_id": "r1",
            "metadata": {},
        }
        values.update(overrides)
        return SDPOSample(**values)

    def test_default_provider_never_splices(self) -> None:
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        sample = self.make_sample()
        records = run(fn._call_train([sample]))
        self.assertEqual(records[0]["status"], "unchanged")
        self.assertIsNone(sample.teacher_log_probs)
        self.assertNotIn("sdpo_teacher_log_probs", sample.metadata)

    def test_injected_provider_splices_and_keeps_teacher_none(self) -> None:
        async def provider(group_index, prompt_ids):
            return [7, 8]

        transport = FakeTransport(
            {"meta_info": {"input_token_logprobs": [0.0, -0.5, -0.4, -0.3, -0.2]}}
        )
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        sample = self.make_sample()
        records = run(
            fn._call_train(
                [sample],
                privileged_hint_provider=provider,
                transport=transport,
            )
        )
        self.assertEqual(records[0]["status"], "spliced")
        url, payload = transport.calls[0]
        self.assertTrue(url.endswith("/generate"))
        self.assertEqual(payload["input_ids"], [7, 8, 10, 11, 12])
        self.assertTrue(payload["return_logprob"])
        self.assertEqual(payload["max_new_tokens"], 0)
        self.assertEqual(
            sample.metadata["sdpo_teacher_log_probs"], [-0.4, -0.3, -0.2]
        )
        self.assertIsNone(sample.teacher_log_probs)
        self.assertIsNone(records[0]["teacher_log_probs"])

    def test_solved_group_is_not_escalated(self) -> None:
        async def provider(group_index, prompt_ids):
            return [1]

        transport = FakeTransport({"meta_info": {"input_token_logprobs": [0.0] * 4}})
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        sample = self.make_sample(passes=2)
        records = run(
            fn._call_train(
                [sample],
                privileged_hint_provider=provider,
                transport=transport,
            )
        )
        self.assertEqual(records[0]["status"], "unchanged")
        self.assertEqual(transport.calls, [])

    def test_malformed_provider_result_is_skipped(self) -> None:
        async def provider(group_index, prompt_ids):
            return ["not-a-token"]

        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        sample = self.make_sample()
        records = run(fn._call_train([sample], privileged_hint_provider=provider))
        self.assertEqual(records[0]["status"], "unchanged")
        self.assertIsNone(sample.teacher_log_probs)

    def test_response_shorter_than_declared_length_is_not_spliced(self) -> None:
        async def provider(group_index, prompt_ids):
            return [7, 8]

        transport = FakeTransport({"meta_info": {"input_token_logprobs": [0.0] * 5}})
        fn = SDPOHarborRolloutFn(RolloutConfig(max_new_tokens=1))
        sample = self.make_sample(tokens=[10], response_length=3)
        records = run(
            fn._call_train(
                [sample],
                privileged_hint_provider=provider,
                transport=transport,
            )
        )
        self.assertEqual(records[0]["status"], "unchanged")
        self.assertEqual(records[0]["reason"], "response_tokens_shorter_than_length")
        self.assertNotIn("sdpo_teacher_log_probs", sample.metadata)
        self.assertEqual(transport.calls, [])


if __name__ == "__main__":
    unittest.main()
