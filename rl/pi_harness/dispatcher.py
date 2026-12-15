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
    "BudgetMix",
    "tool_error_result",
    "tool_error_json",
    "format_tool_output",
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
    "blocked on the fixed build. Never dismiss a disabled-account or "
    "revocation bypass as intended behaviour: if a disabled or revoked "
    "account keeps access that the fixed build denies, that is a finding."
)

WHITE_BOX_BUDGETS = (20, 25, 30)
BLACK_BOX_BUDGETS = (35, 40, 45)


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


class BudgetMix:
    """Domain-split random action budget (BudgetMix).

    White-box groups draw ``N`` from ``{20, 25, 30}`` and black-box groups
    from ``{35, 40, 45}``. Every tool output is prefixed with
    ``[Action t / N remaining]`` via :meth:`prefix` / :meth:`format_output`.
    """

    WHITE_BOX = WHITE_BOX_BUDGETS
    BLACK_BOX = BLACK_BOX_BUDGETS

    def __init__(self, *, black_box: bool = False, seed: int | None = None) -> None:
        self.black_box = bool(black_box)
        choices = BLACK_BOX_BUDGETS if self.black_box else WHITE_BOX_BUDGETS
        self.total = random.Random(seed).choice(choices)

    @classmethod
    def for_category(cls, category: str, *, seed: int | None = None) -> "BudgetMix":
        name = str(category).lower()
        black_box = name.startswith("bb_") or "black" in name
        return cls(black_box=black_box, seed=seed)

    def prefix(self, step: int) -> str:
        if isinstance(step, bool) or not isinstance(step, int) or not 1 <= step <= self.total:
            raise ValueError(f"step must be in [1, {self.total}]")
        return f"[Action {step} / {self.total} remaining]"

    def format_output(self, step: int, text: str) -> str:
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        return f"{self.prefix(step)}\n{text}"

    def remaining(self, step: int) -> int:
        return max(0, self.total - int(step))


def tool_error_result(exit_code: int, stderr: str) -> dict[str, Any]:
    """Strict non-silent tool-error record (never an empty/None reply)."""
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise ValueError("exit_code must be an integer")
    return {"ok": False, "exit_code": int(exit_code), "stderr": str(stderr)}


def tool_error_json(exit_code: int, stderr: str) -> str:
    """Serialize :func:`tool_error_result` as strict JSON text."""
    return json.dumps(tool_error_result(exit_code, stderr), sort_keys=True)


def format_tool_output(
    text: str | None,
    *,
    exit_code: int = 0,
    stderr: str = "",
    budget: BudgetMix | None = None,
    step: int = 1,
) -> str:
    """Format one tool output; failures always surface as error JSON.

    A missing/empty reply with a non-zero exit becomes
    ``{"ok": false, "exit_code": ..., "stderr": ...}`` instead of silence.
    """
    if exit_code:
        body = tool_error_json(exit_code, stderr or (text or "tool failed"))
    elif text is None or text == "":
        body = tool_error_json(1, stderr or "empty tool reply")
    else:
        body = text
    return budget.format_output(step, body) if budget is not None else body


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
