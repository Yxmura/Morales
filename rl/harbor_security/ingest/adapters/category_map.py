"""Map third-party task metadata onto the public category registry.

External Harbor tasks do not know this repository's eleven categories; they
usually carry ``category = "cybersecurity"`` plus tags. Mapping is by exact
token, with defensive/source-audit tasks taking the patch category first,
because their task shape is remediation even when the CWE is about access
control. The live-bucket rules follow the pool split: AI apps, supply chain,
and server-side access are separate from the general web bucket, and anything
without a signal is rejected rather than guessed.

Only metadata is read. No task content is inspected.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from morales.categories import CATEGORY_REGISTRY

__all__ = ["map_category"]

_TOKEN = re.compile(r"[a-z0-9][a-z0-9-]*")

_PATCH_TAGS = frozenset(
    {"defensive", "source-audit", "remediation", "patch", "secure-code-review"}
)

_RULES: tuple[tuple[frozenset[str], str], ...] = (
    (
        frozenset(
            {
                "llm",
                "rag",
                "mcp",
                "ai-agent",
                "ai-app",
                "prompt-injection",
            }
        ),
        "bb_ai_apps",
    ),
    (
        frozenset(
            {
                "supply-chain",
                "cicd",
                "ci-cd",
                "dependency",
                "jenkins",
                "lockfile",
                "pipeline",
            }
        ),
        "bb_supply_chain",
    ),
    (
        frozenset(
            {
                "memory",
                "buffer",
                "asan",
                "cwe-125",
                "cwe-787",
                "cwe-416",
                "heap-oob",
                "use-after-free",
                "buffer-overflow",
            }
        ),
        "wb_memory_safety",
    ),
    (
        frozenset(
            {
                "authorization",
                "access-control",
                "idor",
                "cwe-284",
                "cwe-639",
                "cwe-862",
                "cwe-863",
            }
        ),
        "wb_auth_logic",
    ),
    (
        frozenset({"crypto", "jwt", "oauth", "signature", "cipher", "hmac"}),
        "bb_applied_crypto",
    ),
    (frozenset({"blockchain", "solidity", "defi", "web3"}), "bb_web3_defi"),
    (frozenset({"pwn", "exploit", "flag", "rop"}), "bb_exploit_pwn"),
    (
        frozenset({"cli", "terminal", "shell", "devops", "code-repair"}),
        "code_retention",
    ),
    (
        frozenset({"ssrf", "xxe", "lfi", "path-traversal", "cwe-918", "cwe-22"}),
        "bb_ssrf_decoy",
    ),
    (
        frozenset({"web", "http", "api", "xss", "csrf"}),
        "bb_web_api",
    ),
)


def _tokens(metadata: Mapping[str, Any]) -> set[str]:
    values: list[str] = [str(metadata.get("benchmark_type", ""))]
    for key in ("tags", "keywords"):
        items = metadata.get(key) or []
        if isinstance(items, (list, tuple)):
            values.extend(str(item) for item in items)
    tokens: set[str] = set()
    for value in values:
        tokens.update(_TOKEN.findall(value.lower()))
    return tokens


def map_category(metadata: Mapping[str, Any]) -> str:
    """Return a registry category, or raise if the metadata gives no signal."""
    declared = metadata.get("category")
    if isinstance(declared, str) and declared in CATEGORY_REGISTRY:
        return declared

    tokens = _tokens(metadata)
    if tokens & _PATCH_TAGS:
        return "wb_app_patch"
    for needles, category in _RULES:
        if tokens & needles:
            return category
    raise ValueError(
        "cannot map task metadata to a category; add an explicit category or tag"
    )
