"""Torch-path UP-GRPO/ECHO loss (skipped when torch is unavailable).

The CPU scaffold runs stdlib-only; these tests execute only in a Miles-like
environment with torch installed (e.g. python3.12 + torch CPU).
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import torch

    from loss import up_echo_loss

    _HAVE_TORCH = True
except Exception:  # pragma: no cover - environment dependent
    torch = None  # type: ignore[assignment]
    _HAVE_TORCH = False


@unittest.skipUnless(_HAVE_TORCH, "torch not installed")
class TorchLossTests(unittest.TestCase):
    def test_packed_total_logits_and_gradient_direction(self) -> None:
        logits = torch.zeros(1, 4, 3, requires_grad=True)
        batch = {
            "tokens": [[9, 9, 0, 1]],
            "response_lengths": [2],
            "total_lengths": [4],
            "advantages": [-1.0],
            "old_log_probs": [[-2.0, -2.0]],
            "loss_masks": [[1, 1]],
            "echo_obs_masks": torch.tensor([[1, 0]]),
            "rltl_insight_masks": [[0, 1]],
            "action_fork_weights": [[2.0, 0.5]],
        }
        loss, metrics = up_echo_loss(None, batch, logits, None)
        self.assertIsInstance(loss, torch.Tensor)
        self.assertGreater(metrics["echo_loss"], 0.0)
        self.assertGreater(metrics["rltl_loss"], 0.0)
        self.assertEqual(metrics["pg_tokens"], 2.0)
        loss.backward()
        # Prompt rows get no gradient; response rows do.
        self.assertEqual(float(logits.grad[0, 0].abs().sum()), 0.0)
        self.assertEqual(float(logits.grad[0, 1].abs().sum()), 0.0)
        self.assertGreater(float(logits.grad[0, 2].abs().sum()), 0.0)

    def test_positive_branch_gradient_is_reinforce(self) -> None:
        logits = torch.zeros(1, 2, 3, requires_grad=True)
        batch = {"tokens": [[0, 1]], "advantages": [2.0], "echo_obs_masks": [[0, 0]]}
        loss, metrics = up_echo_loss(None, batch, logits, None)
        self.assertEqual(metrics["pg_loss"], 0.0)  # self-anchored forward value
        loss.backward()
        # d(-adv*(logp-logp.detach()))/dlogits at token 0, sample-mean over 2:
        # -2 * (onehot - p) / 2 -> token0 negative, others positive.
        self.assertAlmostEqual(float(logits.grad[0, 0, 0]), -2.0 / 3.0, places=5)
        self.assertAlmostEqual(float(logits.grad[0, 0, 1]), 1.0 / 3.0, places=5)

    def test_per_sample_total_rows_offset(self) -> None:
        logits = torch.zeros(2, 4, 3, requires_grad=True)
        batch = {
            "tokens": [[9, 9, 0, 1], [8, 8, 2, 0]],
            "response_lengths": [2, 2],
            "total_lengths": [4, 4],
            "advantages": [1.0, 1.0],
            "echo_obs_masks": [[1, 0], [0, 1]],
        }
        _loss, metrics = up_echo_loss(None, batch, logits, None)
        self.assertEqual(metrics["echo_tokens"], 2.0)
        self.assertEqual(metrics["pg_tokens"], 4.0)


if __name__ == "__main__":
    unittest.main()
