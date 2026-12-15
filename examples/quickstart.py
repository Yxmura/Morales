#!/usr/bin/env python3
"""Morales quickstart: rewards + trace masks + UP-GRPO/ECHO loss, no GPU.

Run from a source checkout (``python3 examples/quickstart.py``) or after
``pip install .`` from anywhere. Everything here is stdlib-only; the loss
runs its pure-Python path when torch is absent.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from morales import RewardConfig, compute_r_total, get_category, plan_totals
    from morales.trace import convert_with_echo_masks, up_echo_loss
except ModuleNotFoundError:  # run from a source checkout without installing
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from morales import RewardConfig, compute_r_total, get_category, plan_totals
    from morales.trace import convert_with_echo_masks, up_echo_loss


def main() -> int:
    # 1. Category registry: your own tasks slot into the same shape.
    spec = get_category("wb_app_patch")
    print(f"category={spec.name} budget={spec.action_budget} tools={list(spec.allowed_tools)}")
    print(f"pool totals: {plan_totals()}")

    # 2. Reward contract with neutral defaults (tune via RewardConfig/env).
    reward = compute_r_total(
        {"R_term": "verified", "y_gt": 1.0, "p": 0.9, "turns": 12},
        RewardConfig(turn_cap=0.2, per_turn_cost=0.005),
    )
    print(f"verified reward (p=0.9): {reward:.3f}")

    # 3. Trace-level conversion: echo masks after <expect> predictions,
    #    fork weights on tool-call / high-entropy think tokens.
    text = (
        "<think>maybe the buffer overflows here</think> "
        "<expect>vul triggers on the crafted input</expect> "
        "HTTP 500 AddressSanitizer heap-buffer-overflow"
    )
    words = text.split()
    sample = {
        "tokens": [i % 7 for i in range(len(words))],
        "response_length": len(words),
        "text": text,
        "entropies": [0.1, 0.9] * 20,
    }
    train = convert_with_echo_masks(None, [sample])
    print(f"echo-masked tokens: {sum(train['echo_obs_masks'][0])}")
    print(f"fork weights mean: {sum(train['action_fork_weights'][0]) / len(words):.3f}")

    # 4. UP-GRPO + ECHO loss on plain nested lists (or torch tensors).
    batch = {
        "tokens": train["tokens"],
        "response_lengths": train["response_lengths"],
        "advantages": [1.0],
        "echo_obs_masks": train["echo_obs_masks"],
        "action_fork_weights": train["action_fork_weights"],
        "modified_response_masks": train["modified_response_masks"],
    }
    logits = [[[0.0] * 7 for _ in words]]
    loss, metrics = up_echo_loss(None, batch, logits, None)
    print("loss metrics:", json.dumps(metrics, indent=2, sort_keys=True))
    assert metrics["echo_loss"] > 0, "ECHO term should be active on masked observations"
    print(f"total loss: {loss:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
