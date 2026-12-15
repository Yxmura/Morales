"""Print or validate the category matrix: ``python -m morales``.

No network, no private data: the CLI reads the registries and, with
``--check-tasks``, the public Harbor manifests. ``--pool`` prints the 450-task
bundle composition instead of the per-category policy matrix.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

from morales.categories import (
    CATEGORY_REGISTRY,
    TRAINING_CATEGORIES,
    buckets,
    plan_totals,
)
from morales.diagnostic import diagnostic_groups, diagnostic_totals
from morales.pool import (
    POOL_BUNDLES,
    PROGRESSIVE_VIEW_QUOTA,
    PROGRESSIVE_VIEWS,
    pool_totals,
)

__all__ = ["main"]


def matrix() -> dict:
    return {
        "totals": plan_totals(),
        "buckets": buckets(),
        "categories": [
            {
                "name": spec.name,
                "bucket": spec.bucket,
                "share": spec.budget_share,
                "tasks": spec.planned_tasks,
                "network": spec.network_mode,
                "budget": spec.action_budget,
                "tvcache": spec.enable_tvcache,
                "tools": list(spec.allowed_tools),
            }
            for spec in (CATEGORY_REGISTRY[name] for name in TRAINING_CATEGORIES)
        ],
    }


def diagnostic() -> dict:
    return {
        "totals": diagnostic_totals(),
        "groups": [group.as_dict() for group in diagnostic_groups()],
    }


def pool() -> dict:
    return {
        "totals": pool_totals(),
        "progressive_views": {
            "quota": PROGRESSIVE_VIEW_QUOTA,
            "views": list(PROGRESSIVE_VIEWS),
        },
        "bundles": [bundle.as_dict() for bundle in POOL_BUNDLES],
    }


def check_tasks(root: Path) -> list[str]:
    errors: list[str] = []
    task_files = sorted(root.glob("*/task.toml"))
    if not task_files:
        return [f"no task.toml under {root}"]
    seen = set()
    for path in task_files:
        try:
            metadata = tomllib.loads(path.read_text(encoding="utf-8"))["metadata"]
        except (OSError, KeyError, tomllib.TOMLDecodeError) as error:
            errors.append(f"{path}: {error}")
            continue
        category = metadata.get("category")
        if category not in CATEGORY_REGISTRY:
            errors.append(f"{path}: unknown category {category!r}")
            continue
        seen.add(category)
    missing = set(TRAINING_CATEGORIES) - seen
    if missing:
        errors.append(f"no fixture for categories: {sorted(missing)}")
    return errors


def _print_matrix(data: dict) -> None:
    print(
        f"{'bucket':<6} {'category':<20} {'share':>6} {'tasks':>6} "
        f"{'network':<9} {'budget':>6} {'tvcache':>7}"
    )
    for row in data["categories"]:
        print(
            f"{row['bucket']:<6} {row['name']:<20} {row['share']:>5.1f}% "
            f"{row['tasks']:>6} {row['network']:<9} {row['budget']:>6} "
            f"{str(row['tvcache']):>7}"
        )
    totals = data["totals"]
    print(f"{'':<6} {'total':<20} {totals['share']:>5.1f}% {totals['tasks']:>6}")
    parts = [
        f"{bucket} {values['tasks']} ({values['share']:.1f}%)"
        for bucket, values in data["buckets"].items()
    ]
    print("buckets: " + ", ".join(parts))


def _print_pool(data: dict) -> None:
    print(f"{'bucket':<6} {'tasks':>5} {'access':<8} {'category':<18} {'license':<14} bundle")
    for bundle in data["bundles"]:
        print(
            f"{bundle['bucket']:<6} {bundle['tasks']:>5} {bundle['access']:<8} "
            f"{bundle['category']:<18} {bundle['license']:<14} {bundle['name']}"
        )
    totals = data["totals"]
    print(
        f"{'':<6} {totals['tasks']:>5} {'':<8} {'':<18} {'':<14} "
        f"{totals['bundles']} bundles"
    )


def _print_diagnostic(data: dict) -> None:
    print(f"{'group':<22} {'tasks':>5}  sources")
    for group in data["groups"]:
        sources = ", ".join(
            f"{source['name']} {source['tasks']}" for source in group["sources"]
        )
        print(f"{group['name']:<22} {group['tasks']:>5}  {sources}")
    totals = data["totals"]
    print(
        f"{'total':<22} {totals['tasks']:>5}  "
        f"{totals['groups']} groups, k={totals['samples_per_task']} samples per task"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Morales category and pool matrix")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--pool", action="store_true", help="print the 450-task bundle composition")
    parser.add_argument(
        "--diagnostic", action="store_true", help="print the 100-task pre-RL diagnostic plan"
    )
    parser.add_argument("--check-tasks", type=Path)
    args = parser.parse_args(argv)

    if args.check_tasks is not None:
        errors = check_tasks(args.check_tasks)
        for error in errors:
            print(error, file=sys.stderr)
        if errors:
            return 1
        print(f"categories ok: {plan_totals()['categories']} training categories covered")
        return 0

    if args.diagnostic:
        data = diagnostic()
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            _print_diagnostic(data)
        return 0

    if args.pool:
        data = pool()
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            _print_pool(data)
        return 0

    data = matrix()
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        _print_matrix(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
