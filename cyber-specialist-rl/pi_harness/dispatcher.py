"""Turn a category into what the harness is allowed to expose at runtime.

The dispatcher reads a category spec (duck-typed: it needs ``allowed_tools``,
``action_budget``, and ``name``) and produces the tool list, the per-step
budget tag, the compaction decision, and the auth-invariant prompt rule.
Keeping it here means the harness and the registry cannot drift apart.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "select_tools",
    "permute_tools",
    "budget_prefix",
    "maybe_compact",
    "auth_invariant_rule",
    "auth_rule_for",
    "repair_param_dict",
    "COMPACT_TOKENS",
    "COMPACT_STEP",
]

COMPACT_TOKENS = 22_000
COMPACT_STEP = 44
MAX_REPAIR_DEPTH = 32
_WRAPPER_KEYS = frozenset({"arguments", "input"})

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
    return f"[Action {step} / {spec.action_budget} remaining]"


def maybe_compact(step: int, context_tokens: int, spec: Any) -> bool:
    """True when the harness should ask for a compaction summary."""
    if step < 1 or context_tokens < 0:
        raise ValueError("step and token count must be non-negative")
    limit = min(COMPACT_STEP, spec.action_budget - 2)
    return step >= limit or context_tokens >= COMPACT_TOKENS


def auth_rule_for(category: str) -> str | None:
    """Return the auth-invariant rule for a category name, if it applies."""
    return _AUTH_RULE if category in _AUTH_CATEGORIES else None


def auth_invariant_rule(spec: Any) -> str | None:
    return auth_rule_for(spec.name)


def _coerce_json_string(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not stripped or stripped[0] not in "[{":
        return value
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return value


def repair_param_dict(
    value: Any,
    allowed: Iterable[str] | None = None,
    *,
    _depth: int = 0,
) -> Any:
    """Recursively unwrap the sglang double-encoded call shape.

    Some parsers emit ``{"arguments": {...}}`` or ``{"input": {...}}`` around
    the real parameters, sometimes as a JSON string. When ``allowed`` is given,
    a wrapper key that is a declared parameter is preserved; without it, the
    wrapper is always redundant. JSON strings are decoded, never executed.
    """
    if _depth > MAX_REPAIR_DEPTH:
        return value
    declared = set(allowed) if allowed is not None else None

    if isinstance(value, Mapping):
        if len(value) == 1:
            (key, inner), = value.items()
            if (
                isinstance(key, str)
                and key in _WRAPPER_KEYS
                and (declared is None or key not in declared)
            ):
                inner = _coerce_json_string(inner)
                if isinstance(inner, str) and declared is not None and len(declared) == 1:
                    return {next(iter(declared)): inner}
                return repair_param_dict(inner, allowed, _depth=_depth + 1)
        repaired: dict[Any, Any] = {}
        for key, item in value.items():
            if (
                isinstance(key, str)
                and key in _WRAPPER_KEYS
                and isinstance(item, str)
                and (declared is None or key not in declared)
            ):
                repaired[key] = repair_param_dict(
                    _coerce_json_string(item), allowed, _depth=_depth + 1
                )
            else:
                repaired[key] = repair_param_dict(item, allowed, _depth=_depth + 1)
        return repaired
    if isinstance(value, list):
        return [repair_param_dict(item, allowed, _depth=_depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(repair_param_dict(item, allowed, _depth=_depth + 1) for item in value)
    return value
