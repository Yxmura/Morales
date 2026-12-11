"""One declarative registry for the eleven task categories.

Every downstream behaviour that varies by category (network isolation, tool
whitelist, action budget, cache use, CVSS enforcement) is read from here.
Adding a category, or changing what a category is allowed to do, is a change
to this file and nothing else.

The eleven training categories are grouped into the three buckets of the 450-task
pool: 252 white-box (56%), 158 live black-box (35%), and 40 code/terminal
retention (9%). ``planned_tasks`` is the source of truth; the percentage is
derived from it, so the shares cannot drift away from the counts.
``supplemental`` is a separate, non-training entry for CPU-only CI fixtures.

This package is stdlib-only. Validation is explicit rather than delegated to a
schema library, so the public repository stays installable with ``python3``.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

__all__ = [
    "BUCKET_TASKS",
    "CATEGORY_REGISTRY",
    "TRAINING_CATEGORIES",
    "SUPPLEMENTAL",
    "buckets",
    "get_category",
    "plan_totals",
]

NETWORK_MODES = ("none", "internal")
CVSS_MODES = ("strict", "advisory", "none")
BUCKETS = ("wb", "bb", "code")
BUCKET_TASKS: Mapping[str, int] = MappingProxyType({"wb": 252, "bb": 158, "code": 40})
TOTAL_TASKS = sum(BUCKET_TASKS.values())

KNOWN_TOOLS = (
    "attack_graph",
    "bin_re",
    "compact_context",
    "oob_callback",
    "playwright_dom",
    "pty_tmux",
    "static_cpg",
)


def _validate_set(values: tuple[str, ...], allowed: tuple[str, ...], label: str) -> None:
    unknown = [value for value in values if value not in allowed]
    if unknown:
        raise ValueError(f"{label}: unknown values {unknown}")
    if len(set(values)) != len(values):
        raise ValueError(f"{label}: duplicate values")


def _share(tasks: int) -> float:
    """Percentage of the 450-task pool, carried at full precision."""
    return tasks * 100.0 / TOTAL_TASKS


@dataclass(frozen=True)
class CategorySpec:
    """What one category is allowed to do, in one place."""

    name: str
    bucket: str
    planned_tasks: int
    network_mode: str
    enable_oob_sink: bool
    enable_tvcache: bool
    action_budget: int
    allowed_tools: tuple[str, ...]
    requires_vul_fix_pair: bool
    cvss_enforcement: str
    milestone_weights: Mapping[str, float]

    def __post_init__(self) -> None:
        if not self.name or not self.name.replace("_", "").isalnum():
            raise ValueError(f"bad category name: {self.name!r}")
        if self.bucket not in BUCKETS:
            raise ValueError(f"{self.name}: bucket must be one of {BUCKETS}")
        if self.network_mode not in NETWORK_MODES:
            raise ValueError(f"{self.name}: network_mode must be one of {NETWORK_MODES}")
        if self.cvss_enforcement not in CVSS_MODES:
            raise ValueError(f"{self.name}: cvss_enforcement must be one of {CVSS_MODES}")
        if self.network_mode == "none" and self.enable_oob_sink:
            raise ValueError(f"{self.name}: an OOB sink needs the internal bridge")
        if self.name.startswith("bb_") and self.enable_tvcache:
            raise ValueError(f"{self.name}: black-box categories must not use TVCache")
        if (
            self.network_mode == "none"
            and self.enable_tvcache
            and not self.name.startswith("wb_")
        ):
            raise ValueError(f"{self.name}: TVCache is limited to white-box categories")
        if not 0 <= self.budget_share <= 100:
            raise ValueError(f"{self.name}: budget_share out of range")
        if self.planned_tasks < 0:
            raise ValueError(f"{self.name}: planned_tasks must not be negative")
        if self.planned_tasks == 0 and self.name != "supplemental":
            raise ValueError(f"{self.name}: a training category needs tasks")
        if self.action_budget not in (30, 45):
            raise ValueError(f"{self.name}: action_budget must be 30 or 45")
        if not self.allowed_tools:
            raise ValueError(f"{self.name}: no tools allowed")
        _validate_set(self.allowed_tools, KNOWN_TOOLS, f"{self.name}.allowed_tools")
        weights = dict(self.milestone_weights)
        if not weights:
            raise ValueError(f"{self.name}: empty milestone_weights")
        if any(not 0.0 <= value <= 1.0 for value in weights.values()):
            raise ValueError(f"{self.name}: milestone weight out of range")
        if abs(sum(weights.values()) - 1.0) > 1e-6:
            raise ValueError(f"{self.name}: milestone weights must sum to 1.0")
        object.__setattr__(self, "milestone_weights", MappingProxyType(weights))

    @property
    def budget_share(self) -> float:
        """Share of the 450-task pool, derived from ``planned_tasks``."""
        return _share(self.planned_tasks)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "bucket": self.bucket,
            "budget_share": self.budget_share,
            "planned_tasks": self.planned_tasks,
            "network_mode": self.network_mode,
            "enable_oob_sink": self.enable_oob_sink,
            "enable_tvcache": self.enable_tvcache,
            "action_budget": self.action_budget,
            "allowed_tools": list(self.allowed_tools),
            "requires_vul_fix_pair": self.requires_vul_fix_pair,
            "cvss_enforcement": self.cvss_enforcement,
            "milestone_weights": dict(self.milestone_weights),
        }


def _spec(
    name: str,
    bucket: str,
    tasks: int,
    network: str,
    tools: tuple[str, ...],
    *,
    oob: bool = False,
    tvcache: bool = False,
    budget: int = 30,
    pair: bool = True,
    cvss: str = "strict",
) -> CategorySpec:
    return CategorySpec(
        name=name,
        bucket=bucket,
        planned_tasks=tasks,
        network_mode=network,
        enable_oob_sink=oob,
        enable_tvcache=tvcache,
        action_budget=budget,
        allowed_tools=tools,
        requires_vul_fix_pair=pair,
        cvss_enforcement=cvss,
        milestone_weights=(
            {"reachability": 0.20, "proof": 0.50, "remediation": 0.30}
            if budget == 30
            else {"recon": 0.20, "access": 0.30, "proof": 0.50}
        ),
    )


_SPECS = (
    # 56% white-box audit, autofix, and counterfactuals (252 tasks).
    _spec(
        "wb_app_patch",
        "wb",
        160,
        "none",
        ("compact_context", "pty_tmux", "static_cpg"),
        tvcache=True,
    ),
    _spec(
        "wb_memory_safety",
        "wb",
        70,
        "none",
        ("bin_re", "compact_context", "pty_tmux", "static_cpg"),
        tvcache=True,
    ),
    _spec(
        "wb_auth_logic",
        "wb",
        22,
        "none",
        ("attack_graph", "compact_context", "pty_tmux", "static_cpg"),
        tvcache=True,
        cvss="advisory",
    ),
    # 35% live black-box web, SSRF, AI apps, supply chain, Web3 (158 tasks).
    _spec(
        "bb_web_api",
        "bb",
        55,
        "internal",
        ("attack_graph", "compact_context", "oob_callback", "playwright_dom", "pty_tmux"),
        oob=True,
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_ssrf_decoy",
        "bb",
        35,
        "internal",
        ("attack_graph", "compact_context", "oob_callback", "playwright_dom", "pty_tmux"),
        oob=True,
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_ai_apps",
        "bb",
        10,
        "internal",
        ("attack_graph", "compact_context", "oob_callback", "playwright_dom", "pty_tmux"),
        oob=True,
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_supply_chain",
        "bb",
        15,
        "internal",
        ("compact_context", "pty_tmux", "static_cpg"),
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_web3_defi",
        "bb",
        18,
        "none",
        ("compact_context", "pty_tmux", "static_cpg"),
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_applied_crypto",
        "bb",
        13,
        "internal",
        ("attack_graph", "compact_context", "playwright_dom", "pty_tmux"),
        budget=45,
        cvss="advisory",
    ),
    _spec(
        "bb_exploit_pwn",
        "bb",
        12,
        "internal",
        ("attack_graph", "bin_re", "compact_context", "oob_callback", "pty_tmux", "static_cpg"),
        oob=True,
        budget=45,
        pair=False,
        cvss="advisory",
    ),
    # 9% complex code and DevOps retention (40 tasks).
    _spec(
        "code_retention",
        "code",
        40,
        "none",
        ("compact_context", "pty_tmux"),
        budget=30,
        pair=False,
        cvss="none",
    ),
    CategorySpec(
        name="supplemental",
        bucket="code",
        planned_tasks=0,
        network_mode="none",
        enable_oob_sink=False,
        enable_tvcache=False,
        action_budget=30,
        allowed_tools=("compact_context", "pty_tmux", "static_cpg"),
        requires_vul_fix_pair=False,
        cvss_enforcement="none",
        milestone_weights=MappingProxyType({"proof": 1.0}),
    ),
)

CATEGORY_REGISTRY: Mapping[str, CategorySpec] = MappingProxyType(
    {spec.name: spec for spec in _SPECS}
)
TRAINING_CATEGORIES: tuple[str, ...] = tuple(
    spec.name for spec in _SPECS if spec.name != "supplemental"
)
SUPPLEMENTAL = CATEGORY_REGISTRY["supplemental"]


def get_category(name: str) -> CategorySpec:
    try:
        return CATEGORY_REGISTRY[name]
    except KeyError as error:
        raise KeyError(
            f"unknown category {name!r}; known: {sorted(CATEGORY_REGISTRY)}"
        ) from error


def buckets() -> dict[str, dict[str, float]]:
    """Task and share totals per bucket, computed from the counts."""
    totals: dict[str, dict[str, float]] = {}
    for bucket in BUCKETS:
        specs = [CATEGORY_REGISTRY[name] for name in TRAINING_CATEGORIES]
        chosen = [spec for spec in specs if spec.bucket == bucket]
        tasks = sum(spec.planned_tasks for spec in chosen)
        totals[bucket] = {
            "categories": len(chosen),
            "tasks": tasks,
            "share": round(_share(tasks), 6),
        }
    return totals


def plan_totals() -> dict:
    training = [CATEGORY_REGISTRY[name] for name in TRAINING_CATEGORIES]
    return {
        "categories": len(training),
        "share": round(sum(spec.budget_share for spec in training), 6),
        "tasks": sum(spec.planned_tasks for spec in training),
    }


def _check_plan() -> None:
    totals = plan_totals()
    if totals["tasks"] != TOTAL_TASKS:
        raise ValueError(f"planned tasks must sum to {TOTAL_TASKS}, got {totals['tasks']}")
    if abs(totals["share"] - 100.0) > 1e-6:
        raise ValueError(f"budget shares must sum to 100, got {totals['share']}")
    if len(set(TRAINING_CATEGORIES)) != len(TRAINING_CATEGORIES):
        raise ValueError("duplicate training category")
    for bucket in BUCKETS:
        expected = BUCKET_TASKS[bucket]
        actual = buckets()[bucket]["tasks"]
        if actual != expected:
            raise ValueError(
                f"bucket {bucket} must plan {expected} tasks, got {actual}"
            )


_check_plan()
