#!/usr/bin/env python3
"""Statically validate public Harbor task bundles without executing them."""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

REQUIRED_PATHS = (
    "instruction.md",
    "environment/Dockerfile",
    "solution/solve.sh",
    "tests/test.sh",
)


def validate_task(task_dir: Path) -> list[str]:
    errors: list[str] = []

    for relative_path in REQUIRED_PATHS:
        if not (task_dir / relative_path).is_file():
            errors.append(f"missing required file: {relative_path}")

    task_config = task_dir / "task.toml"
    if not task_config.is_file():
        errors.append("missing required file: task.toml")
    else:
        try:
            config = tomllib.loads(task_config.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            errors.append(f"cannot read task.toml: {error}")
        else:
            environment = config.get("environment")
            if not isinstance(environment, dict):
                errors.append("task.toml must define an [environment] table")
            else:
                if environment.get("network_mode") != "no-network":
                    errors.append(
                        "environment.network_mode must be 'no-network'"
                    )
                if environment.get("gpus", 0) != 0:
                    errors.append("environment.gpus must be 0")
                if environment.get("mcp_servers"):
                    errors.append("environment.mcp_servers must be empty")

            for phase in ("agent", "verifier"):
                phase_config = config.get(phase, {})
                if not isinstance(phase_config, dict):
                    errors.append(f"[{phase}] must be a TOML table")
                    continue

                if phase_config.get("network_mode") not in (
                    None,
                    "no-network",
                ):
                    errors.append(
                        f"{phase}.network_mode must be 'no-network' when set"
                    )

                if phase == "verifier":
                    if phase_config.get("environment_mode") != "separate":
                        errors.append(
                            "verifier.environment_mode must be 'separate'"
                        )
                    verifier_environment = phase_config.get("environment")
                    if not isinstance(verifier_environment, dict):
                        errors.append(
                            "verifier.environment must define an offline table"
                        )
                    else:
                        if verifier_environment.get("network_mode") != "no-network":
                            errors.append(
                                "verifier.environment.network_mode must be "
                                "'no-network'"
                            )
                        if verifier_environment.get("gpus", 0) != 0:
                            errors.append(
                                "verifier.environment.gpus must be 0"
                            )
                        if verifier_environment.get("mcp_servers"):
                            errors.append(
                                "verifier.environment.mcp_servers must be empty"
                            )

    if any(path.name == ".git" for path in task_dir.rglob(".git")):
        errors.append("task bundle must not contain .git metadata")

    return errors


def validate_root(root: Path) -> list[tuple[Path, str]]:
    if not root.is_dir():
        return [(root, "task directory does not exist")]

    task_configs = sorted(root.rglob("task.toml"))
    if not task_configs:
        return [(root, "no task.toml files found")]

    errors: list[tuple[Path, str]] = []
    for task_config in task_configs:
        task_dir = task_config.parent
        errors.extend((task_dir, error) for error in validate_task(task_dir))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=Path("harbor/tasks"),
        help="directory containing Harbor task bundles",
    )
    args = parser.parse_args()

    errors = validate_root(args.root)
    if errors:
        for task_dir, error in errors:
            print(f"{task_dir}: {error}", file=sys.stderr)
        return 1

    task_count = sum(1 for _ in args.root.rglob("task.toml"))
    print(f"Validated {task_count} Harbor task(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
