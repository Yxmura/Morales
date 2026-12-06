"""Turn a category into what the harness is allowed to expose at runtime.

The dispatcher reads a category spec (duck-typed: it needs ``allowed_tools``,
``action_budget``, and ``name``) and produces the tool list, the per-step
budget tag, the compaction decision, and the auth-invariant prompt rule.
Keeping it here means the harness and the registry cannot drift apart.
"""

from __future__ import annotations

import random
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "select_tools",
    "permute_tools",
    "budget_prefix",
    "maybe_compact",
    "auth_invariant_rule",
    "repair_param_dict",
    "COMPACT_TOKENS",
    "COMPACT_STEP",
]

COMPACT_TOKENS = 22_000
COMPACT_STEP = 44

_AUTH_CATEGORIES = ("wb_auth_logic", "bb_web_api")
_AUTH_RULE = (
    "Auth invariant: every object read or mutation must be attempted as the "
    "owning role and as a different role. A finding is proven only when the "
    "non-owning role violates the invariant on the vulnerable build and is "
    "blocked on the fixed build."
)


def _tool_names(tools: Sequence[Mapping[str, Any]]) -> list[str]:
    names = []
    for tool in tools:
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("every tool needs a non-empty 'name'")
        names.append(name)
    if len(set(names)) != len(names):
        raise ValueError("duplicate tool names")
    return names


def select_tools(
    tools: Sequence[Mapping[str, Any]], spec: Any
) -> list[Mapping[str, Any]]:
    """Return only the tools this category allows, in catalog order."""
    names = _tool_names(tools)
    selected = [
        tool for tool, name in zip(tools, names) if name in spec.allowed_tools
    ]
    missing = set(spec.allowed_tools) - set(names)
    if missing:
        raise ValueError(f"category {spec.name} allows tools missing from the catalog: {sorted(missing)}")
    return selected


def permute_tools(
    tools: Sequence[Mapping[str, Any]], seed: int | None = None
) -> list[Mapping[str, Any]]:
    """Deterministic shuffle so tool order cannot be memorised by position."""
    shuffled = list(tools)
    random.Random(seed).shuffle(shuffled)
    return shuffled


def budget_prefix(step: int, spec: Any) -> str:
    if not isinstance(step, int) or step < 1 or step > spec.action_budget:
        raise ValueError(f"step must be in [1, {spec.action_budget}]")
    return f"[Action {step}/{spec.action_budget} | {spec.action_budget - step} remaining]"


def maybe_compact(step: int, context_tokens: int, spec: Any) -> bool:
    """True when the harness should ask for a compaction summary."""
    if step < 1 or context_tokens < 0:
        raise ValueError("step and token count must be non-negative")
    limit = min(COMPACT_STEP, spec.action_budget - 2)
    return step >= limit or context_tokens >= COMPACT_TOKENS


def auth_invariant_rule(spec: Any) -> str | None:
    return _AUTH_RULE if spec.name in _AUTH_CATEGORIES else None


def repair_param_dict(
    arguments: Mapping[str, Any] | None, allowed: Iterable[str]
) -> dict[str, Any]:
    """Unwrap the sglang double-encoded call shape.

    Some parsers emit ``{"arguments": {...}}`` or ``{"input": {...}}`` instead
    of the tool's real parameters. Unwrap only when the wrapper key is not a
    declared parameter, so a tool that genuinely owns an ``input`` field is
    left alone.
    """
    if arguments is None:
        return {}
    if not isinstance(arguments, Mapping):
        raise ValueError("tool arguments must be an object")
    allowed = set(allowed)
    keys = set(arguments)
    if len(keys) == 1:
        wrapper = next(iter(keys))
        if wrapper in ("arguments", "input") and wrapper not in allowed:
            inner = arguments[wrapper]
            if isinstance(inner, Mapping):
                return dict(inner)
            if isinstance(inner, str) and len(allowed) == 1:
                return {next(iter(allowed)): inner}
    return dict(arguments)
