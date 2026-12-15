"""Trace-level data conversion and UP-GRPO/ECHO/RLTL;DR loss (torch-free)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data import build_action_fork_weights, convert_with_echo_masks  # noqa: E402
from loss import masked_cross_entropy, token_policy_term, up_echo_loss  # noqa: E402

DSML = "<\uff5cdsml\uff5cinvoke name=\"bash\">x</\uff5cdsml\uff5cinvoke>"


def echo_sample() -> dict:
    text = (
        "<think>maybe the buffer overflows here</think> "
        "<expect>vul triggers on the crafted input</expect> "
        "HTTP 500 AddressSanitizer heap-buffer-overflow "
        f"{DSML}"
    )
    words = text.split()
    return {
        "tokens": [i % 7 for i in range(len(words))],
        "response_length": len(words),
        "text": text,
        "entropies": [0.1, 0.9] * 20,
    }


class EchoMaskTests(unittest.TestCase):
    def test_informative_observation_after_expect_is_masked(self) -> None:
        out = convert_with_echo_masks(None, [echo_sample()])
        masks = out["echo_obs_masks"][0]
        self.assertEqual(sum(masks), 4)  # HTTP 500 AddressSanitizer <text>
        self.assertTrue(all(m == 0 for m in masks[:7]))

    def test_build_log_after_expect_is_not_masked(self) -> None:
        sample = echo_sample()
        sample["text"] = sample["text"].replace(
            "HTTP 500 AddressSanitizer heap-buffer-overflow",
            "-- Configuring cmake error: tar failed",
        )
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(sum(out["echo_obs_masks"][0]), 0)

    def test_segmented_turn0_system_and_build_log_stay_zero(self) -> None:
        sample = {
            "tokens": list(range(12)),
            "response_length": 12,
            "segments": [
                {"start": 0, "end": 2, "kind": "system", "turn": 0, "text": "HTTP 500 system"},
                {"start": 2, "end": 3, "kind": "expect", "text": "<expect>x</expect>"},
                {"start": 3, "end": 6, "kind": "observation", "text": "HTTP 500 boom"},
                {"start": 6, "end": 9, "kind": "build_log", "text": "cmake --build error:"},
                {"start": 9, "end": 12, "kind": "observation", "text": "pytest FAILED test_x"},
            ],
        }
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(out["echo_obs_masks"][0], [0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0])

    def test_miles_keys_and_response_alignment(self) -> None:
        sample = echo_sample()
        sample["tokens"] = sample["tokens"] + [99, 99]
        sample["response_length"] = len(sample["text"].split())
        out = convert_with_echo_masks(None, [[sample]])
        for key in ("tokens", "response_lengths", "rewards", "raw_reward",
                    "truncated", "sample_indices", "loss_masks", "rollout_ids"):
            self.assertIn(key, out)
        self.assertEqual(len(out["loss_masks"][0]), out["response_lengths"][0])
        self.assertEqual(len(out["echo_obs_masks"][0]), out["response_lengths"][0])


class CoordinateAlignmentTests(unittest.TestCase):
    def test_full_coord_segments_shift_per_sample(self) -> None:
        # Prompt 40 tokens, response 60. Full-coord segments (system segment
        # included) shift as a whole: obs at full 90-95 -> response 50-54.
        sample = {
            "tokens": list(range(100)),
            "response_length": 60,
            "segments": [
                {"start": 0, "end": 40, "kind": "system", "turn": 0, "text": "sys"},
                {"start": 85, "end": 90, "kind": "expect", "text": "<expect>x</expect>"},
                {"start": 90, "end": 95, "kind": "observation", "text": "HTTP 500 boom"},
                {"start": 95, "end": 100, "kind": "think", "text": "t"},
            ],
        }
        masks = convert_with_echo_masks(None, [sample])["echo_obs_masks"][0]
        self.assertEqual([i for i, v in enumerate(masks) if v], [50, 51, 52, 53, 54])

    def test_word_proxy_fails_safe_when_token_count_mismatches(self) -> None:
        sample = {
            "tokens": list(range(20)),
            "response_length": 20,
            "text": "<expect>x</expect> HTTP 500 boom now",
        }
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(sum(out["echo_obs_masks"][0]), 0)

    def test_offset_mapping_aligns_text_masks_to_tokens(self) -> None:
        sample = {
            "tokens": [5, 6, 7, 8],
            "response_length": 4,
            "text": "<expect>e</expect> HTTP 500 boom",
            "offset_mapping": [(0, 18), (19, 23), (24, 27), (28, 32)],
        }
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(out["echo_obs_masks"][0], [0, 1, 1, 1])

    def test_modified_mask_full_length_uses_tail(self) -> None:
        sample = {
            "tokens": list(range(10)),
            "response_length": 4,
            "modified_response_masks": [1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
        }
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(out["modified_response_masks"][0], [0, 0, 0, 0])


class TranscriptProducerTests(unittest.TestCase):
    def _transcript(self) -> list[dict]:
        return [
            {"role": "system", "text": "sys prompt", "token_start": 0, "token_end": 2},
            {"role": "assistant", "text": "<expect>hit</expect>", "token_start": 2, "token_end": 4},
            {"role": "tool", "text": "HTTP 500 boom", "token_start": 4, "token_end": 7},
            {"role": "assistant", "text": "thinking", "token_start": 7, "token_end": 9},
        ]

    def test_convert_derives_segments_from_transcript(self) -> None:
        sample = {
            "tokens": list(range(12)),
            "response_length": 12,
            "metadata": {"transcript": self._transcript()},
        }
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual([i for i, v in enumerate(out["echo_obs_masks"][0]) if v], [4, 5, 6])

    def test_attach_trace_sets_segments_without_overwriting(self) -> None:
        from data import attach_trace

        sample: dict = {"tokens": list(range(12)), "response_length": 12}
        attach_trace(sample, self._transcript())
        self.assertEqual(len(sample["segments"]), 4)
        original = sample["segments"]
        attach_trace(sample, self._transcript())
        self.assertIs(sample["segments"], original)


class ForkWeightTests(unittest.TestCase):
    def test_tool_and_high_entropy_think_outweigh_filler(self) -> None:
        sample = {
            "tokens": list(range(10)),
            "response_length": 10,
            "text": "a b c d e f g h i j",
            "segments": [
                {"start": 0, "end": 5, "kind": "think", "text": "t"},
                {"start": 5, "end": 7, "kind": "tool_call", "text": "call"},
            ],
            "entropies": [0.0, 0.1, 0.2, 0.3, 9.0, 1.0, 1.0, 1.0, 1.0, 1.0],
        }
        weights = build_action_fork_weights(sample)
        self.assertAlmostEqual(sum(weights) / len(weights), 1.0, places=9)
        self.assertGreater(weights[4], weights[0])
        self.assertEqual(weights[5], weights[4])

    def test_dsml_text_spans_get_tool_weight(self) -> None:
        weights = build_action_fork_weights(echo_sample())
        self.assertGreater(max(weights), 1.0)


class RltlInsightTests(unittest.TestCase):
    def _sample(self, **overrides) -> dict:
        insight = "First sentence root cause here. Second sentence fix direction. Third extra."
        text = f"{echo_sample()['text']} {insight}"
        words = text.split()
        sample = {
            "tokens": [i % 7 for i in range(len(words))],
            "response_length": len(words),
            "text": text,
            "passes": 0,
            "attempts": 8,
            "rltl_insight": insight,
        }
        sample.update(overrides)
        return sample

    def test_mask_covers_first_two_sentences_only(self) -> None:
        out = convert_with_echo_masks(None, [self._sample()])
        masks = out["rltl_insight_masks"][0]
        # "First sentence root cause here." (5) + "Second sentence fix direction." (4)
        self.assertEqual(sum(masks), 9)
        self.assertEqual(masks[-2:], [0, 0])

    def test_non_zero_eight_groups_get_no_insight_mask(self) -> None:
        for overrides in ({"attempts": 4}, {"passes": 1}):
            out = convert_with_echo_masks(None, [self._sample(**overrides)])
            self.assertEqual(sum(out["rltl_insight_masks"][0]), 0)

    def test_no_insight_text_means_no_mask(self) -> None:
        sample = self._sample()
        del sample["rltl_insight"]
        out = convert_with_echo_masks(None, [sample])
        self.assertEqual(sum(out["rltl_insight_masks"][0]), 0)


class LossTests(unittest.TestCase):
    def _batch(self, **overrides) -> dict:
        batch = {
            "tokens": [[0, 1, 2]],
            "advantages": [1.0],
            "old_log_probs": [[-2.0, -2.0, -2.0]],
            "echo_obs_masks": [[1, 1, 0]],
            "rltl_insight_masks": [[0, 0, 1]],
        }
        batch.update(overrides)
        return batch

    def test_echo_and_rltl_loss_positive(self) -> None:
        logits = [[[0.0, 0.0, 0.0]] * 3]
        loss, metrics = up_echo_loss(None, self._batch(), logits, None)
        self.assertGreater(metrics["echo_loss"], 0.0)
        self.assertGreater(metrics["rltl_loss"], 0.0)
        self.assertAlmostEqual(loss, metrics["total_loss"], places=9)

    def test_positive_branch_unclipped_negative_branch_clipped(self) -> None:
        # A>0: self-anchored forward value is 0 by design (the torch path
        # carries the unclipped gradient); no clip is applied.
        self.assertAlmostEqual(token_policy_term(-0.1, -2.0, 1.0), 0.0)
        # A<0 with ratio ~0: clipped surrogate binds at 0.8.
        self.assertAlmostEqual(token_policy_term(-5.0, 0.0, -1.0), 0.8, places=5)

    def test_modified_mask_and_rs_veto_exclude_tokens(self) -> None:
        logits = [[[0.0, 0.0, 0.0]] * 3]
        _, metrics = up_echo_loss(
            None, self._batch(modified_response_masks=[[0, 0, 0]]), logits, None
        )
        self.assertEqual(metrics["pg_tokens"], 0.0)
        self.assertGreater(metrics["echo_loss"], 0.0)
        _, vetoed = up_echo_loss(
            None, self._batch(rs_weights=[[0.0, 0.0, 0.0]]), logits, None
        )
        self.assertEqual(vetoed["pg_tokens"], 0.0)

    def test_fork_weights_scale_the_policy_term(self) -> None:
        logits = [[[0.0, 0.0, 0.0]] * 3]
        batch = self._batch(advantages=[-1.0])
        _, plain = up_echo_loss(None, batch, logits, None)
        _, weighted = up_echo_loss(
            None, self._batch(advantages=[-1.0], action_fork_weights=[[3.0, 3.0, 3.0]]), logits, None
        )
        self.assertNotEqual(plain["pg_loss"], 0.0)
        self.assertAlmostEqual(weighted["pg_loss"], 3.0 * plain["pg_loss"], places=9)

    def test_packed_logits_split_per_sample(self) -> None:
        batch = {
            "tokens": [[0, 1], [2, 0]],
            "advantages": [1.0, 1.0],
            "echo_obs_masks": [[1, 0], [0, 1]],
        }
        packed = [[[0.0, 0.0, 0.0]] * 4]
        _, metrics = up_echo_loss(None, batch, packed, None)
        self.assertEqual(metrics["echo_tokens"], 2.0)
        self.assertEqual(metrics["pg_tokens"], 4.0)

    def test_plural_loss_masks_key_is_respected(self) -> None:
        logits = [[[0.0, 0.0, 0.0]] * 3]
        batch = self._batch()
        del batch["advantages"]
        batch["advantages"] = [-1.0]
        batch["loss_masks"] = [[0, 0, 1]]
        _, metrics = up_echo_loss(None, batch, logits, None)
        self.assertEqual(metrics["pg_tokens"], 1.0)

    def test_packed_total_length_logits_split_by_segment(self) -> None:
        batch = {
            "tokens": [[9, 9, 0, 1]],
            "response_lengths": [2],
            "total_lengths": [4],
            "advantages": [1.0],
            "echo_obs_masks": [[1, 0]],
        }
        packed = [[[0.0, 0.0, 0.0]] * 4]
        _, metrics = up_echo_loss(None, batch, packed, None)
        self.assertEqual(metrics["echo_tokens"], 1.0)

    def test_per_sample_total_rows_are_prompt_offset(self) -> None:
        batch = {
            "tokens": [[9, 9, 0, 1]],
            "response_lengths": [2],
            "total_lengths": [4],
            "advantages": [[1.0, 1.0]],
            "echo_obs_masks": [[1, 0]],
        }
        logits = [[[0.0, 0.0, 0.0]] * 4]
        _, metrics = up_echo_loss(None, batch, logits, None)
        self.assertEqual(metrics["echo_tokens"], 1.0)
        self.assertEqual(metrics["pg_tokens"], 2.0)

    def test_tensor_like_columns_are_converted(self) -> None:
        class FakeTensor:
            def __init__(self, data):
                self._data = data

            def tolist(self):
                return self._data

            def detach(self):
                return self

            def cpu(self):
                return self

        batch = self._batch()
        batch["loss_masks"] = FakeTensor([[0, 1, 1]])
        batch["echo_obs_masks"] = FakeTensor([[1, 0, 0]])
        logits = [[[0.0, 0.0, 0.0]] * 3]
        _, metrics = up_echo_loss(None, batch, logits, None)
        self.assertEqual(metrics["pg_tokens"], 2.0)
        self.assertEqual(metrics["echo_tokens"], 1.0)

    def test_masked_cross_entropy(self) -> None:
        value = masked_cross_entropy(
            [[[0.0, 0.0], [0.0, 0.0]]], [[0, 1]], mask=[[1, 0]]
        )
        self.assertAlmostEqual(value, 0.6931471805599453, places=9)


if __name__ == "__main__":
    unittest.main()
