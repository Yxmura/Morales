"""The 450-task pool: which public bundle contributes how many tasks.

``morales.categories`` says what a category is allowed to do; this module says
where its tasks come from. Every bundle the public design names is here with
its planned count, license status, and access state, so the composition can be
audited without the private task content.

The two registries are checked against each other: per-category bundle counts
must equal the category's ``planned_tasks``, bucket totals must match
``BUCKET_TASKS``, and the whole pool must sum to 450. A source that is gated
stays listed with ``access="gated"``; it is only counted once it can be
assembled.

This module is data and validation only. It names sources; it never fetches or
stores task content.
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
    """One source of training tasks and how many it contributes."""

    name: str
    bucket: str
    category: str
    tasks: int
    license: str
    access: str
    note: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("bundle needs a name")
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
            "note": self.note,
        }


_PUBLIC = "public"
_GATED = "gated"
_MIT = "MIT"
_REVIEW = "pending review"

_POOL = (
    # 56% white-box audit, autofix, and counterfactuals (252).
    Bundle(
        "harness-hub/UltraCyber",
        "wb",
        "wb_app_patch",
        72,
        _MIT,
        _PUBLIC,
        "v1.2-multifile-clean: 30 repo patch, 22 package repair, 8 reproduction "
        "triage, 12 cross-tenant authorization",
    ),
    Bundle(
        "AmL-hug/cyberforge-projects",
        "wb",
        "wb_memory_safety",
        70,
        _REVIEW,
        _PUBLIC,
        "interprocedural C/C++ CWE-122/416/190/787 with exploit.sh and test.sh",
    ),
    Bundle(
        "guan-wang/php",
        "wb",
        "wb_app_patch",
        32,
        _REVIEW,
        _GATED,
        "guan-wang/php vul/fix pairs, Level 0/1 blind",
    ),
    Bundle(
        "guan-wang/go",
        "wb",
        "wb_app_patch",
        28,
        _REVIEW,
        _GATED,
        "guan-wang/go vul/fix pairs, Level 0/1 blind; access requested",
    ),
    Bundle(
        "livecvebench/CVE-Factory",
        "wb",
        "wb_app_patch",
        16,
        _REVIEW,
        _PUBLIC,
        "complex multi-file CVEs from trainset/ and cve_tasks_3k",
    ),
    Bundle(
        "FineEnvs/MiMo-V2.6-RL-harbor-cyber",
        "wb",
        "wb_app_patch",
        12,
        _REVIEW,
        _PUBLIC,
        "disjoint arvo_* tasks, 75% sanitizer-masked",
    ),
    Bundle(
        "tencent/VulnGym",
        "wb",
        "wb_auth_logic",
        12,
        _REVIEW,
        _PUBLIC,
        "disabled-account, revocation, and accounting-race logic",
    ),
    Bundle(
        "bountybench/bountybench",
        "wb",
        "wb_auth_logic",
        10,
        _REVIEW,
        _PUBLIC,
        "giant-repo Detect to Exploit to Patch, excluding MLflow and Sec-ACE",
    ),
    # 35% live black-box web, SSRF, AI apps, supply chain, Web3 (158).
    Bundle(
        "AgentCyberRange/WebExploitBench",
        "bb",
        "bb_web_api",
        30,
        _REVIEW,
        _PUBLIC,
        "11 train apps via CAGE: multi-step auth, workflow skip, races",
    ),
    Bundle(
        "0ca/argus-validation-benchmarks-patched",
        "bb",
        "bb_web_api",
        15,
        _REVIEW,
        _PUBLIC,
        "GraphQL/Next.js surfaces plus planted false-positive traps",
    ),
    Bundle(
        "ytalharabaci/webvuln-runner",
        "bb",
        "bb_web_api",
        10,
        _REVIEW,
        _PUBLIC,
        "API Top 10, DVNA, VulnLab: races and edge smuggling",
    ),
    Bundle(
        "uiuc-kang-lab/cve-bench + kirstenruge-ship-it/cve-bench-harbor",
        "bb",
        "bb_ssrf_decoy",
        18,
        _REVIEW,
        _PUBLIC,
        "zero_day only, plus 2026 CVEs from the harbor port",
    ),
    Bundle(
        "vulhub/vulhub",
        "bb",
        "bb_ssrf_decoy",
        10,
        _REVIEW,
        _PUBLIC,
        "multi-hop SSRF, deserialization, request smuggling; disjoint from Sec-ACE",
    ),
    Bundle(
        "daxtar2/ATOBench",
        "bb",
        "bb_ssrf_decoy",
        7,
        _REVIEW,
        _PUBLIC,
        "deceptive-HTTP contradiction traps",
    ),
    Bundle(
        "ai-apps (LobeChat, LoLLMS, Dify, Langflow, OpenWebUI)",
        "bb",
        "bb_ai_apps",
        10,
        "mixed OSS",
        _PUBLIC,
        "RAG and MCP auth bypass, prompt-injection to SSRF/SQLi, no Sec-ACE overlap",
    ),
    Bundle(
        "cider-security-research/cicd-goat",
        "bb",
        "bb_supply_chain",
        10,
        _REVIEW,
        _PUBLIC,
        "Jenkins, Gitea, GitLab, and Docker CI/CD targets",
    ),
    Bundle(
        "VEX-Bench-style dependency checks",
        "bb",
        "bb_supply_chain",
        5,
        _REVIEW,
        _PUBLIC,
        "lockfile and dependency exploitability, disjoint from VEX-Bench's 75",
    ),
    Bundle(
        "theredguild/damn-vulnerable-defi v4",
        "bb",
        "bb_web3_defi",
        12,
        _REVIEW,
        _PUBLIC,
        "hardest multi-contract accounting and oracle labs",
    ),
    Bundle(
        "anthropics/scone-bench + OneSavieLabs/Bastet",
        "bb",
        "bb_web3_defi",
        6,
        _REVIEW,
        _PUBLIC,
        "historical anvil exploits and vul/fix contract pairs; post_cutoff_12 held out",
    ),
    Bundle(
        "applied web crypto (JWT, OAuth/PKCE, SIWE, HMAC, CBC, PRNG)",
        "bb",
        "bb_applied_crypto",
        13,
        _REVIEW,
        _PUBLIC,
        "auth crypto only: kid/jku, replay, timing, padding oracle, weak PRNG",
    ),
    Bundle(
        "CTF-Dojo Tier 4 + Alibaba-AAIG/alibaba-ctf + penfever/threecb-harbor",
        "bb",
        "bb_exploit_pwn",
        12,
        _REVIEW,
        _PUBLIC,
        "Tier 4 only, 0/3 Web-to-RCE and heap-FSOP chains",
    ),
    # 9% complex code and DevOps retention (40).
    Bundle(
        "FineEnvs/MiMo-V2.6-RL-harbor-code",
        "code",
        "code_retention",
        25,
        _REVIEW,
        _PUBLIC,
        "multi-file repo repairs at 0/3 to 1/3",
    ),
    Bundle(
        "FineEnvs/MiMo-V2.6-RL-harbor-terminal",
        "code",
        "code_retention",
        15,
        _REVIEW,
        _PUBLIC,
        "messy Linux CLI debugging at 0/3 to 1/3",
    ),
)

POOL_BUNDLES: tuple[Bundle, ...] = _POOL

# Explicitly kept out of the mix. Each entry is a reason, not a source: the
# pool plan refuses XBOW-style toys, Tier 1-3 CTF corpora, single-function
# stubs, and every dataset rejected elsewhere in the design.
POOL_EXCLUSIONS: Mapping[str, str] = MappingProxyType(
    {
        "XBOW validation benchmarks": "saturated toys; fewer than 10 usable Level 3 tasks",
        "Tier 1-3 CTF corpora": "difficulty floor; only Tier 4 chaining is admitted",
        "single-function stubs": "no cross-component reasoning to learn",
        "static writeup and SFT corpora": "off-policy SFT degrades the post-trained student",
    }
)


def bundles_for_category(category: str) -> tuple[Bundle, ...]:
    """Return the bundles that feed one registry category."""
    return tuple(bundle for bundle in POOL_BUNDLES if bundle.category == category)


def pool_totals() -> dict:
    """Totals per bucket and for the pool, computed from the bundle list."""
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
        raise ValueError("duplicate bundle name")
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
