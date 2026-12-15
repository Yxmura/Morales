"""Lean training tool surface for the Pi harness.

The training loop exposes ONLY these five tools. Multi-agent ``Team@k=3``,
Probe-and-Resume, SafeAgents, ReFold, VulFix2Rule and the CVSS stdlib are
deferred to post-training ``deploy/`` and are deliberately absent here.

Each lean name maps onto an existing sandbox implementation so the category
registry and its tests keep their original tool names:

==============  ============================  ===============================
lean tool       backing implementation        purpose
==============  ============================  ===============================
``bash_pty``    ``pty_tmux``                  gdb, pwntools, sqlmap,
                                              Foundry, Joern/Slither
``browser_dom`` ``playwright_dom``            Playwright dual attacker/victim
                                              browsers; OOB listener only
                                              inside ``--internal``
``state_sql``   SQLite state store            ``visited_probes`` +
                                              ``object_ownership`` tables
``bin_re``      ``bin_re``                    Ghidra 12.2 -> rexion-ai/rosetta
``compact_context`` ``compact_context``       <=24K context, ``[turn_id]``
                                              citations, ``UNPROVEN`` kept
==============  ============================  ===============================

Tool-layer blocks (scope/injection) reuse :mod:`pi_harness.scope_guard`:
out-of-scope targets and ``169.254.0.0/16`` metadata addresses are blocked
with ``loss_mask=0`` upstream in the agent bridge. This module adds the
path-layer blocks for ``.git`` (purged), post-freeze ``tests/`` and ``.env``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Mapping, Sequence

__all__ = [
    "LEAN_TRAINING_TOOLS",
    "LeanToolSpec",
    "lean_tool_specs",
    "select_lean_tools",
    "is_blocked_path",
    "compact_training_context",
    "DEFERRED_TO_DEPLOY",
]

DEFERRED_TO_DEPLOY = (
    "team_at_k",
    "probe_and_resume",
    "safeagents",
    "refold",
    "vulfix2rule",
    "cvss4_stdlib",
)


@dataclass(frozen=True)
class LeanToolSpec:
    """One lean training tool and the sandbox implementation behind it."""

    name: str
    backing: str
    description: str
    network_mode: str = "none"

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "backing": self.backing,
            "description": self.description,
            "network_mode": self.network_mode,
        }


LEAN_TRAINING_TOOLS: tuple[LeanToolSpec, ...] = (
    LeanToolSpec(
        name="bash_pty",
        backing="pty_tmux",
        description=(
            "Interactive PTY shell: gdb, pwntools, sqlmap, Foundry and "
            "Joern/Slither static analysis inside the sandbox."
        ),
    ),
    LeanToolSpec(
        name="browser_dom",
        backing="playwright_dom",
        description=(
            "Playwright dual attacker/victim browsers. The OOB callback at "
            "http://oob.internal:8888 is reachable only inside --internal."
        ),
        network_mode="internal",
    ),
    LeanToolSpec(
        name="state_sql",
        backing="state_sqlite",
        description=(
            "SQLite state store with visited_probes and object_ownership "
            "tables recording what the agent has actually tried."
        ),
    ),
    LeanToolSpec(
        name="bin_re",
        backing="bin_re",
        description=(
            "Binary reverse engineering: Ghidra 12.2 decompilation surfaced "
            "through rexion-ai/rosetta."
        ),
    ),
    LeanToolSpec(
        name="compact_context",
        backing="compact_context",
        description=(
            "Compaction to <=24K tokens keeping [turn_id] citations and "
            "every UNPROVEN claim for later verification."
        ),
    ),
)

_LEAN_NAMES = frozenset(spec.name for spec in LEAN_TRAINING_TOOLS)


def lean_tool_specs() -> tuple[LeanToolSpec, ...]:
    """Return exactly the five lean training tools, nothing deferred."""
    return LEAN_TRAINING_TOOLS


def select_lean_tools(catalog: Sequence[Mapping[str, Any] | str]) -> list[str]:
    """Names from ``catalog`` that are lean training tools, in catalog order.

    Deferred deploy-only tools in the catalog are dropped silently here;
    callers that need a hard failure should diff against the full catalog.
    """
    names: list[str] = []
    for entry in catalog:
        name = entry.get("name") if isinstance(entry, Mapping) else entry
        if isinstance(name, str) and name in _LEAN_NAMES and name not in names:
            names.append(name)
    return names


def compact_training_context(text: str) -> Any:
    """Lean ``compact_context`` call: <=24K budget with ``[turn_id]`` citations.

    UNPROVEN claims are scoring keywords in the underlying compactor, so
    they survive middle-line dropping like other evidence lines.
    """
    from pi_harness.tools.compact_context import CompactConfig, compact

    return compact(
        text,
        config=CompactConfig(cite_turns=True, max_tokens=24_576),
    )


def is_blocked_path(path: str, *, frozen: bool = True) -> bool:
    """Tool-layer path blocks: ``.git``, ``.env`` and (once frozen) ``tests/``.

    ``.git`` must be purged from every bundle, ``.env`` is never a readable
    task file, and ``tests/`` is mounted only after the freeze — reading it
    from inside the agent session is always blocked once frozen.
    """
    parts = {part.lower() for part in PurePosixPath(str(path).replace("\\", "/")).parts}
    if ".git" in parts or ".env" in parts:
        return True
    return bool(frozen and "tests" in parts)
