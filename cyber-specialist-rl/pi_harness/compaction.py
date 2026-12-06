"""Context compaction that never drops an unproven claim.

Compaction keeps the system prompt, the most recent turns, and every message
that carries an ``UNPROVEN`` tag. Dropping an unproven claim silently would
turn "I did not verify this" into "this never happened", which is exactly the
kind of reward-hacking path the harness is meant to close.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

__all__ = ["UNPROVEN", "should_compact", "compact_messages", "COMPACT_TOKENS", "COMPACT_STEP"]

UNPROVEN = "UNPROVEN"
COMPACT_TOKENS = 22_000
COMPACT_STEP = 44


def should_compact(step: int, context_tokens: int, action_budget: int) -> bool:
    if step < 1:
        raise ValueError("step must be positive")
    if context_tokens < 0:
        raise ValueError("context_tokens must be non-negative")
    limit = min(COMPACT_STEP, action_budget - 2)
    return step >= limit or context_tokens >= COMPACT_TOKENS


def compact_messages(
    messages: Sequence[dict[str, Any]], keep_last: int = 6
) -> list[dict[str, Any]]:
    """Keep system turns, recent turns, and anything tagged UNPROVEN."""
    if keep_last < 1:
        raise ValueError("keep_last must be positive")
    total = len(messages)
    keep_from = max(0, total - keep_last)

    kept: list[dict[str, Any]] = []
    for index, message in enumerate(messages):
        role = message.get("role")
        text = message.get("content")
        tagged = isinstance(text, str) and UNPROVEN in text
        if role == "system" or index >= keep_from or tagged:
            kept.append(message)
    return kept
