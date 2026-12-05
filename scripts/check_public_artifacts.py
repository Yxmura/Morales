#!/usr/bin/env python3
"""Reject common private research artifacts from the public Git file set."""

from __future__ import annotations

import subprocess
import sys
from pathlib import PurePosixPath

FORBIDDEN_DIRECTORIES = {
    "artifacts",
    "checkpoints",
    "models",
    "private_data",
    "rollouts",
    "torch_dist",
    "traces",
    "training_data",
    "weights",
}
FORBIDDEN_SUFFIXES = (
    ".ckpt",
    ".distcp",
    ".gguf",
    ".key",
    ".pem",
    ".pth",
    ".pt",
    ".safetensors",
    ".trajectory.jsonl",
)
FORBIDDEN_NAMES = {
    "eval_holdout.jsonl",
    "train_450.jsonl",
}


def private_artifact_reason(path: str) -> str | None:
    normalized = path.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    parts = {part.lower() for part in candidate.parts}
    filename = candidate.name.lower()

    if parts & FORBIDDEN_DIRECTORIES:
        return "path includes a private-artifact directory"
    if filename == ".env" or (
        filename.startswith(".env.")
        and filename != ".env.example"
    ):
        return "environment files must not be published"
    if filename in FORBIDDEN_NAMES:
        return "private training or holdout data must not be published"
    if filename.startswith("train_") and filename.endswith(".jsonl"):
        return "training data must not be published"
    if filename.endswith(FORBIDDEN_SUFFIXES):
        return "private model, trace, or credential artifact must not be published"
    return None


def public_git_paths() -> list[str]:
    result = subprocess.run(
        [
            "git",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.splitlines()


def main() -> int:
    try:
        paths = public_git_paths()
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Could not inspect Git file set: {error}", file=sys.stderr)
        return 2

    findings = [
        (path, reason)
        for path in paths
        if (reason := private_artifact_reason(path)) is not None
    ]
    if findings:
        for path, reason in findings:
            print(f"Blocked: {path}: {reason}", file=sys.stderr)
        return 1

    print(f"Public artifact path check passed ({len(paths)} files).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
