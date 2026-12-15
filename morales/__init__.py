"""Morales: a reusable, stdlib-only RL harness toolkit.

Public reusable surface (no GPU, network, or torch required):

- Category registry and 450-task pool composition
  (:mod:`morales.categories`, :mod:`morales.pool`).
- 100-task pre-RL diagnostic plan (:mod:`morales.diagnostic`).
- CVSS v4.0 base scoring (:mod:`morales.cvss4`).
- Reward contract — neutral-default Brier + group-relative rewards with
  StageGate/PreVision/ForkDPO/Re:Max extensions
  (:mod:`morales.rl_contract.rewards`).
- Trace-level training data + custom loss for Miles
  (:mod:`morales.trace`: ``convert_with_echo_masks``, ``up_echo_loss``).

The ``rl/`` scaffold (Miles launch, Harbor/Pi harness) builds on these
primitives for the Morales training run; see ``docs/reusing-morales.md``.
"""

from morales.categories import (
    BUCKET_TASKS,
    CATEGORY_REGISTRY,
    SUPPLEMENTAL,
    TRAINING_CATEGORIES,
    CategorySpec,
    buckets,
    get_category,
    plan_totals,
)
from morales.diagnostic import (
    DIAGNOSTIC_K,
    DIAGNOSTIC_TOTAL,
    DiagnosticGroup,
    diagnostic_groups,
    diagnostic_totals,
)
from morales.pool import (
    ACCESS_STATES,
    CANDIDATES_TARGET,
    POOL_BUNDLES,
    POOL_EXCLUSIONS,
    Bundle,
    bundles_for_category,
    pool_totals,
)
from morales.rl_contract.rewards import (
    RewardConfig,
    compute_r_total,
    pprs_brier_post_process,
)
from morales.trace import convert_with_echo_masks, up_echo_loss

__all__ = [
    "ACCESS_STATES",
    "DIAGNOSTIC_K",
    "DIAGNOSTIC_TOTAL",
    "DiagnosticGroup",
    "BUCKET_TASKS",
    "Bundle",
    "CANDIDATES_TARGET",
    "CATEGORY_REGISTRY",
    "POOL_BUNDLES",
    "POOL_EXCLUSIONS",
    "SUPPLEMENTAL",
    "TRAINING_CATEGORIES",
    "CategorySpec",
    "buckets",
    "bundles_for_category",
    "diagnostic_groups",
    "diagnostic_totals",
    "get_category",
    "plan_totals",
    "pool_totals",
    "RewardConfig",
    "compute_r_total",
    "pprs_brier_post_process",
    "convert_with_echo_masks",
    "up_echo_loss",
]
