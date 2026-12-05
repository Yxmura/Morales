#!/usr/bin/env python3
"""Reject common private research artifacts from the public Git file set.

Covers both the CPU-only Harbor scaffold and the public Tier-1
cyber-specialist-rl tree. This is a path-based guard: it stops the common
mistakes (a checkpoint, a training JSONL, a wrapped archive, a database or
a hosts file) but never replaces a diff review or secret scanning.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import PurePosixPath

FORBIDDEN_DIRECTORIES = {
    "archives",
    "artifacts",
    "bundles",
    "checkpoints",
    "datasets",
    "evolved_prompts",
    "failure_clusters",
    "harbor_bundles",
    "models",
    "private_data",
    "rollouts",
    "torch_dist",
    "traces",
    "training_data",
    "weights",
    "wrapped",
}
FORBIDDEN_SUFFIXES = (
    ".ckpt",
    ".db",
    ".distcp",
    ".gguf",
    ".har",
    ".key",
    ".pcap",
    ".pem",
    ".pth",
    ".pt",
    ".safetensors",
    ".sqlite3",
    ".tar",
    ".tar.gz",
    ".trajectory.jsonl",
    ".zip",
)
FORBIDDEN_NAMES = {
    "brier_tau.json",
    "eval_holdout.jsonl",
    "hosts.sanitized",
    "rb_prompts.json",
    "reward_weights.json",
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
    if filename.endswith("_tuned.json"):
        return "tuned reward coefficients must not be published"
    if filename.endswith(FORBIDDEN_SUFFIXES):
        return "private model, archive, trace, database, or credential artifact"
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
