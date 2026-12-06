"""Print or validate the category matrix: ``python -m morales``.

No network, no private data: the CLI reads the registry and, with
``--check-tasks``, the public Harbor manifests.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

from morales.categories import CATEGORY_REGISTRY, TRAINING_CATEGORIES, plan_totals

__all__ = ["main"]


def matrix() -> dict:
    return {
        "totals": plan_totals(),
        "categories": [
            {
                "name": spec.name,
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Morales category matrix")
    parser.add_argument("--json", action="store_true")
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

    data = matrix()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"{'category':<20} {'share':>6} {'tasks':>6} {'network':<9} {'budget':>6} {'tvcache':>7}")
    for row in data["categories"]:
        print(
            f"{row['name']:<20} {row['share']:>5.0f}% {row['tasks']:>6} "
            f"{row['network']:<9} {row['budget']:>6} {str(row['tvcache']):>7}"
        )
    totals = data["totals"]
    print(f"{'total':<20} {totals['share']:>5.0f}% {totals['tasks']:>6}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
