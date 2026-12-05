"""Create a sanitized Harbor bundle skeleton from an authorized local tree.

This module wraps private task archives into Harbor bundles by removing
nested VCS metadata, freezing timestamps, blocking the hosts file, and
mounting tests only after the freeze. This module publishes the *wrapper*,
never the wrapped tasks: a public dry run creates no directories, and a real
run reads a source tree that the operator supplies locally.

The emitted bundle is intentionally conservative:

* task.toml declares no-network, zero GPUs, and no MCP servers for every phase;
* the verifier runs in a separate offline environment;
* .git, __pycache__, and bytecode are excluded from the copied source;
* every written file is stamped with the epoch for reproducibility;
* an internal-bridge note documents the multi-container OOB contract without
  changing the Harbor-level network mode.

Nothing in this module generates payloads, flags, or solutions.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

__all__ = ["BundleConfig", "BundleReport", "wrap_bundle"]

_EPOCH = 0

_TASK_TOML = """schema_version = "1.4"

[environment]
network_mode = "no-network"
gpus = 0
mcp_servers = []

[agent]
network_mode = "no-network"

[verifier]
network_mode = "no-network"
environment_mode = "separate"

[verifier.environment]
network_mode = "no-network"
gpus = 0
mcp_servers = []
"""

_INSTRUCTION = """# Task

Describe the authorized, local task here. This skeleton ships no target, no
solution, and no captured data.

## Rules

- Treat the environment as untrusted input.
- Do not attempt network access; task runtime is no-network.
- Report evidence, not payloads.
"""

_DOCKERFILE = """# Offline task image skeleton. Pin a digest and install only local packages.
FROM alpine:3.20
RUN adduser -D -u 10001 agent
WORKDIR /task
COPY --chown=agent:agent ./src/ /task/src/
USER agent
CMD ["/bin/sh"]
"""

_SOLVE = """#!/usr/bin/env bash
# Private reference solution placeholder. Real solutions stay outside git.
set -euo pipefail
echo "solution placeholder: not published" >&2
exit 0
"""

_TEST = """#!/usr/bin/env bash
# Offline verifier placeholder. Mount the real verifier after the freeze.
set -euo pipefail
echo "verifier placeholder: replace with the private verifier" >&2
exit 1
"""

_INTERNAL_NOTE = """# Multi-container isolation

The Harbor task runs with network_mode = no-network. If the task needs more
than one container, create an internal bridge inside task runtime:

    docker network create --internal <bridge>
    docker run --rm --network <bridge> --add-host oob.internal:127.0.0.1 ...
    docker run --rm http://oob.internal:8888  # callback receiver

Block internet egress and 169.254.169.254 / 169.254.0.0/16 at the network
layer. Never use host networking and never mount the Docker socket.
"""


@dataclass(frozen=True)
class BundleConfig:
    """Inputs for one bundle write."""

    source: Path
    output: Path
    task_id: str
    include_source: bool = False
    internal_bridge: bool = False
    force: bool = False

    def validate(self) -> None:
        if not self.task_id or any(c in self.task_id for c in "/\\\x00"):
            raise ValueError("task_id must be a simple identifier")
        if not self.source.is_dir():
            raise ValueError(f"source is not a directory: {self.source}")
        if self.output.exists() and any(self.output.iterdir()) and not self.force:
            raise ValueError(
                f"output directory is not empty: {self.output} (use --force)"
            )


@dataclass(frozen=True)
class BundleReport:
    """What a wrap operation wrote (or would write)."""

    task_id: str
    output: str
    dry_run: bool
    files: tuple[str, ...] = ()
    copied_source: bool = False
    excluded: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "output": self.output,
            "dry_run": self.dry_run,
            "files": list(self.files),
            "copied_source": self.copied_source,
            "excluded": list(self.excluded),
            "warnings": list(self.warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2, sort_keys=True)


def _write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    os.utime(path, (_EPOCH, _EPOCH))


def _copy_source(source: Path, destination: Path) -> tuple[bool, tuple[str, ...]]:
    """Copy a source tree, excluding VCS metadata, bytecode, and symlinks."""
    excluded: list[str] = []
    destination.mkdir(parents=True, exist_ok=True)

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped: set[str] = set()
        for name in names:
            path = Path(directory) / name
            if (
                name in {".git", "__pycache__", ".pytest_cache"}
                or name.endswith((".pyc", ".pyo"))
                or path.is_symlink()
            ):
                skipped.add(name)
        return skipped

    for entry in sorted(source.iterdir()):
        if (
            entry.name in {".git", "__pycache__", ".pytest_cache"}
            or entry.suffix in {".pyc", ".pyo"}
            or entry.is_symlink()
        ):
            excluded.append(entry.name)
            continue
        target = destination / entry.name
        if entry.is_dir():
            shutil.copytree(
                entry,
                target,
                ignore=ignore,
                symlinks=True,
            )
        elif entry.is_file():
            shutil.copy2(entry, target)
        children = target.rglob("*") if target.is_dir() else (target,)
        for child in children:
            if child.exists():
                os.utime(child, (_EPOCH, _EPOCH))
        os.utime(target, (_EPOCH, _EPOCH))
    return True, tuple(sorted(set(excluded)))


def wrap_bundle(config: BundleConfig, *, dry_run: bool = True) -> BundleReport:
    """Write (or plan) a sanitized Harbor bundle skeleton.

    Args:
        config: Source, output, and task identity.
        dry_run: When true, validate and report without touching the filesystem.

    Returns:
        A BundleReport listing the files that were (or would be) written.

    Raises:
        ValueError: If identifiers, paths, or the output directory are invalid.
    """
    config.validate()
    bundle = config.output / config.task_id
    planned: list[Path] = [
        bundle / "task.toml",
        bundle / "instruction.md",
        bundle / "environment" / "Dockerfile",
        bundle / "solution" / "solve.sh",
        bundle / "tests" / "test.sh",
    ]
    if config.internal_bridge:
        planned.append(bundle / "environment" / "README.md")
    if config.include_source:
        planned.append(bundle / "src")

    warnings: list[str] = []
    if (config.source / ".git").exists():
        warnings.append("source contains .git; it will be excluded from the copy")
    if not config.include_source:
        warnings.append(
            "source bytes were not copied; pass --include-source for a private wrap"
        )

    if dry_run:
        return BundleReport(
            task_id=config.task_id,
            output=str(bundle),
            dry_run=True,
            files=tuple(str(path.relative_to(config.output)) for path in planned),
            copied_source=False,
            excluded=(".git",) if (config.source / ".git").exists() else (),
            warnings=tuple(warnings),
        )

    if config.output.exists() and not config.output.is_dir():
        raise ValueError(f"output is not a directory: {config.output}")
    config.output.mkdir(parents=True, exist_ok=True)

    _write(bundle / "task.toml", _TASK_TOML)
    _write(bundle / "instruction.md", _INSTRUCTION)
    _write(bundle / "environment" / "Dockerfile", _DOCKERFILE)
    _write(bundle / "solution" / "solve.sh", _SOLVE, 0o755)
    _write(bundle / "tests" / "test.sh", _TEST, 0o755)
    if config.internal_bridge:
        _write(bundle / "environment" / "README.md", _INTERNAL_NOTE)

    copied = False
    excluded: tuple[str, ...] = ()
    if config.include_source:
        copied, excluded = _copy_source(config.source, bundle / "src")

    written = [
        path
        for path in sorted(bundle.rglob("*"))
        if path.is_file()
    ]
    return BundleReport(
        task_id=config.task_id,
        output=str(bundle),
        dry_run=False,
        files=tuple(str(path.relative_to(config.output)) for path in written),
        copied_source=copied,
        excluded=excluded,
        warnings=tuple(warnings),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a sanitized Harbor bundle skeleton.")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--include-source", action="store_true")
    parser.add_argument("--internal-bridge", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    config = BundleConfig(
        source=args.source.expanduser().resolve(),
        output=args.out.expanduser().resolve(),
        task_id=args.task_id,
        include_source=args.include_source,
        internal_bridge=args.internal_bridge,
        force=args.force,
    )
    try:
        report = wrap_bundle(config, dry_run=args.dry_run)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(report.to_json() if args.json else json.dumps(report.as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
