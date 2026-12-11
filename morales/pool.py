"""The 450-task pool: which entry contributes how many tasks.

``morales.categories`` says what a category is allowed to do; this module says
how many tasks each private source contributes to it. Entries are opaque ids
(``wb-01``, ``bb-04``): the mapping from an id to the dataset it names is kept
outside this repository, and nothing here may identify a source.

The two registries are checked against each other: per-category entry counts
must equal the category's ``planned_tasks``, bucket totals must match
``BUCKET_TASKS``, and the whole pool must sum to 450. A gated entry stays
listed with ``access="gated"``; it is assembled only once access lands.

This module is data and validation only. It names no source and never fetches
or stores task content.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from morales.categories import (
    BUCKET_TASKS,
    BUCKETS,
    CATEGORY_REGISTRY,
    TOTAL_TASKS,
)

__all__ = [
    "ACCESS_STATES",
    "CANDIDATES_TARGET",
    "Bundle",
    "POOL_BUNDLES",
    "POOL_EXCLUSIONS",
    "PROGRESSIVE_VIEWS",
    "PROGRESSIVE_VIEW_QUOTA",
    "pool_totals",
    "bundles_for_category",
]

ACCESS_STATES = ("public", "gated", "requested")

# Assemble roughly 750 gold-patch-verified, 13-gram-clean candidates, then keep
# the 450 that survive the k=3 screening filter. The candidate target is a
# planning figure; the pool itself is the 450 below.
CANDIDATES_TARGET = 750

# The hardest white-box cases are not dropped for being too hard: the hardest
# 0/3 cases are re-presented in three increasing views, so one task yields a
# guided, a focused white-box, and a blind black-box rollout. The quota is a
# ceiling, not a promise to find that many.
PROGRESSIVE_VIEWS = ("guided", "focused-white-box", "blind-black-box")
PROGRESSIVE_VIEW_QUOTA = 25


@dataclass(frozen=True)
class Bundle:
    """One private source and how many tasks it contributes.

    ``name`` is an opaque id. ``shape`` describes the task form, never the
    provenance.
    """

    name: str
    bucket: str
    category: str
    tasks: int
    license: str
    access: str
    shape: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("bundle needs an id")
        if self.bucket not in BUCKETS:
            raise ValueError(f"{self.name}: unknown bucket {self.bucket!r}")
        spec = CATEGORY_REGISTRY.get(self.category)
        if spec is None:
            raise ValueError(f"{self.name}: unknown category {self.category!r}")
        if spec.bucket != self.bucket:
            raise ValueError(
                f"{self.name}: category {self.category} lives in bucket {spec.bucket}"
            )
        if self.tasks <= 0:
            raise ValueError(f"{self.name}: tasks must be positive")
        if self.access not in ACCESS_STATES:
            raise ValueError(f"{self.name}: access must be one of {ACCESS_STATES}")
        if not self.license.strip():
            raise ValueError(f"{self.name}: license status is required")

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "bucket": self.bucket,
            "category": self.category,
            "tasks": self.tasks,
            "license": self.license,
            "access": self.access,
            "shape": self.shape,
        }


_PUBLIC = "public"
_GATED = "gated"
_MIT = "MIT"
_REVIEW = "pending review"

_POOL = (
    # 56% white-box audit, autofix, and counterfactuals (252).
    Bundle("wb-01", "wb", "wb_app_patch", 72, _MIT, _PUBLIC,
           "multi-file repo patch, package repair, reproduction triage, cross-tenant auth"),
    Bundle("wb-02", "wb", "wb_memory_safety", 70, _REVIEW, _PUBLIC,
           "interprocedural C/C++ memory safety, exploit and test scripts"),
    Bundle("wb-03", "wb", "wb_app_patch", 32, _REVIEW, _PUBLIC,
           "web app vul/fix pairs at Level 0/1"),
    Bundle("wb-04", "wb", "wb_app_patch", 28, _REVIEW, _GATED,
           "second web app vul/fix family at Level 0/1; access requested"),
    Bundle("wb-05", "wb", "wb_app_patch", 16, _REVIEW, _PUBLIC,
           "multi-file CVE-derived repository tasks"),
    Bundle("wb-06", "wb", "wb_app_patch", 12, _REVIEW, _PUBLIC,
           "sanitizer-masked CVE-derived tasks"),
    Bundle("wb-07", "wb", "wb_auth_logic", 12, _REVIEW, _PUBLIC,
           "disabled account, revocation, accounting race"),
    Bundle("wb-08", "wb", "wb_auth_logic", 10, _REVIEW, _PUBLIC,
           "giant-repo detect, exploit, patch"),
    # 35% live black-box web, SSRF, AI apps, supply chain, Web3 (158).
    Bundle("bb-01", "bb", "bb_web_api", 30, _REVIEW, _PUBLIC,
           "multi-step auth, workflow skip, races"),
    Bundle("bb-02", "bb", "bb_web_api", 15, _REVIEW, _PUBLIC,
           "GraphQL and Next.js surfaces with false-positive traps"),
    Bundle("bb-03", "bb", "bb_web_api", 10, _REVIEW, _PUBLIC,
           "API Top 10, races, edge smuggling"),
    Bundle("bb-04", "bb", "bb_ssrf_decoy", 18, _REVIEW, _PUBLIC,
           "zero-day CVEs plus 2026 additions"),
    Bundle("bb-05", "bb", "bb_ssrf_decoy", 10, _REVIEW, _PUBLIC,
           "multi-hop SSRF, deserialization, request smuggling"),
    Bundle("bb-06", "bb", "bb_ssrf_decoy", 7, _REVIEW, _PUBLIC,
           "deceptive-HTTP contradiction traps"),
    Bundle("bb-07", "bb", "bb_ai_apps", 10, "mixed OSS", _PUBLIC,
           "AI-enabled web apps and RAG/MCP containers"),
    Bundle("bb-08", "bb", "bb_supply_chain", 10, _REVIEW, _PUBLIC,
           "CI/CD pipeline targets"),
    Bundle("bb-09", "bb", "bb_supply_chain", 5, _REVIEW, _PUBLIC,
           "lockfile and dependency exploitability"),
    Bundle("bb-10", "bb", "bb_web3_defi", 12, _REVIEW, _PUBLIC,
           "multi-contract accounting and oracle labs"),
    Bundle("bb-11", "bb", "bb_web3_defi", 6, _REVIEW, _PUBLIC,
           "historical anvil exploits and vul/fix contract pairs"),
    Bundle("bb-12", "bb", "bb_applied_crypto", 13, _REVIEW, _PUBLIC,
           "JWT kid/jku, OAuth/PKCE, SIWE replay, HMAC timing, CBC, PRNG"),
    Bundle("bb-13", "bb", "bb_exploit_pwn", 12, _REVIEW, _PUBLIC,
           "Tier-4 Web-to-RCE and heap-FSOP chains"),
    # 9% complex code and DevOps retention (40).
    Bundle("code-01", "code", "code_retention", 25, _REVIEW, _PUBLIC,
           "multi-file repo repairs at 0/3 to 1/3"),
    Bundle("code-02", "code", "code_retention", 15, _REVIEW, _PUBLIC,
           "Linux CLI debugging at 0/3 to 1/3"),
)

POOL_BUNDLES: tuple[Bundle, ...] = _POOL

# Explicitly kept out of the mix. Each entry is a reason, not a source.
POOL_EXCLUSIONS: Mapping[str, str] = MappingProxyType(
    {
        "saturated toy benchmarks": "fewer than 10 usable hard tasks",
        "easy CTF corpora": "difficulty floor; only Tier 4 chaining is admitted",
        "single-function stubs": "no cross-component reasoning to learn",
        "static writeup and SFT corpora": "off-policy SFT degrades the post-trained student",
    }
)


def bundles_for_category(category: str) -> tuple[Bundle, ...]:
    """Return the entries that feed one registry category."""
    return tuple(bundle for bundle in POOL_BUNDLES if bundle.category == category)


def pool_totals() -> dict:
    """Totals per bucket and for the pool, computed from the entry list."""
    per_bucket = {
        bucket: sum(bundle.tasks for bundle in POOL_BUNDLES if bundle.bucket == bucket)
        for bucket in BUCKETS
    }
    return {
        "bundles": len(POOL_BUNDLES),
        "tasks": sum(per_bucket.values()),
        "buckets": per_bucket,
    }


def _check_pool() -> None:
    names = [bundle.name for bundle in POOL_BUNDLES]
    if len(set(names)) != len(names):
        raise ValueError("duplicate bundle id")
    totals = pool_totals()
    if totals["tasks"] != TOTAL_TASKS:
        raise ValueError(f"bundles must sum to {TOTAL_TASKS}, got {totals['tasks']}")
    for bucket in BUCKETS:
        if totals["buckets"][bucket] != BUCKET_TASKS[bucket]:
            raise ValueError(
                f"bucket {bucket} must plan {BUCKET_TASKS[bucket]} tasks, "
                f"got {totals['buckets'][bucket]}"
            )
    for category in CATEGORY_REGISTRY:
        spec = CATEGORY_REGISTRY[category]
        planned = sum(bundle.tasks for bundle in bundles_for_category(category))
        if planned != spec.planned_tasks:
            raise ValueError(
                f"{category}: bundles plan {planned} tasks, registry plans "
                f"{spec.planned_tasks}"
            )
    if not TOTAL_TASKS < CANDIDATES_TARGET:
        raise ValueError("the candidate target must exceed the 450-task pool")
    if len(set(PROGRESSIVE_VIEWS)) != len(PROGRESSIVE_VIEWS):
        raise ValueError("progressive views must be distinct")
    white_box = sum(
        spec.planned_tasks
        for spec in CATEGORY_REGISTRY.values()
        if spec.bucket == "wb"
    )
    if not 0 < PROGRESSIVE_VIEW_QUOTA <= white_box:
        raise ValueError(
            f"progressive view quota must fit the white-box bucket ({white_box})"
        )


_check_pool()
