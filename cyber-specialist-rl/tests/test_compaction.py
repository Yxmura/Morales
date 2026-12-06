"""Compaction keeps system turns, recent turns, and every UNPROVEN claim."""

import unittest

from pi_harness.compaction import (
    COMPACT_STEP,
    COMPACT_TOKENS,
    compact_messages,
    should_compact,
)


class ThresholdTests(unittest.TestCase):
    def test_step_threshold_respects_the_budget(self) -> None:
        self.assertFalse(should_compact(42, 10, 45))
        self.assertTrue(should_compact(43, 10, 45))
        self.assertTrue(should_compact(28, 10, 30))

    def test_token_threshold(self) -> None:
        self.assertFalse(should_compact(1, COMPACT_TOKENS - 1, 45))
        self.assertTrue(should_compact(1, COMPACT_TOKENS, 45))
        self.assertEqual(COMPACT_STEP, 44)

    def test_bad_inputs_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            should_compact(0, 0, 45)
        with self.assertRaises(ValueError):
            should_compact(1, -1, 45)


class CompactTests(unittest.TestCase):
    def messages(self) -> list[dict]:
        return [
            {"role": "system", "content": "policy"},
            {"role": "assistant", "content": "old thinking"},
            {"role": "tool", "content": "claim UNPROVEN on host A"},
            {"role": "assistant", "content": "middle"},
            {"role": "tool", "content": "recent-1"},
            {"role": "assistant", "content": "recent-2"},
        ]

    def test_unproven_survives_and_order_is_preserved(self) -> None:
        kept = compact_messages(self.messages(), keep_last=2)
        contents = [message["content"] for message in kept]
        self.assertEqual(contents[0], "policy")
        self.assertIn("claim UNPROVEN on host A", contents)
        self.assertEqual(contents[-2:], ["recent-1", "recent-2"])
        self.assertEqual(len(kept), 4)

    def test_keep_last_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            compact_messages(self.messages(), keep_last=0)


if __name__ == "__main__":
    unittest.main()
