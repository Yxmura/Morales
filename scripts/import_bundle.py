#!/usr/bin/env python3
"""Import an external vul/fix bundle as a Harbor task and run it end to end.

Bundle contract (the shape used by C/C++ patch benchmarks)::

    BUNDLE/
      vul/            vulnerable source tree
      fix/            fixed source tree
      build.sh        `sh build.sh SRC OUT` builds one binary from a tree
      probes/         input files; each is passed to the binary as argv[1]
      instruction.md  optional task text

The importer writes a normal task bundle: an image that builds both trees,
a verifier that rebuilds the submission and compares it against the reference
fix on every probe, a solution that copies the fix in, and a task.toml. The
verifier only pays when the vulnerable build still crashes on at least one
probe, the submission never crashes, and its output matches the fixed build.

``--run`` builds the image and checks both outcomes in Docker: unpatched must
score 0, patched must score 1. This is intentionally data-free: point it at a
bundle you are licensed to use. Nothing is downloaded.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from validate_harbor_tasks import validate_task  # noqa: E402

IMAGE_BASE = "debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"

DOCKERFILE = f"""FROM {IMAGE_BASE}

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \\
    && apt-get install -y --no-install-recommends \\
        binutils \\
        gcc \\
        libc6-dev \\
        passwd \\
        python3 \\
    && rm -rf /var/lib/apt/lists/* \\
    && useradd --create-home --uid 10001 --shell /bin/sh agent \\
    && mkdir -p /workspace \\
    && chown agent:agent /workspace

COPY build.sh /opt/fixture/build.sh
COPY vul /opt/fixture/vul
COPY fix /opt/fixture/fix
COPY probes /opt/fixture/probes
RUN sh /opt/fixture/build.sh /opt/fixture/vul /opt/fixture/vuln_bin \\
    && sh /opt/fixture/build.sh /opt/fixture/fix /opt/fixture/fixed_bin \\
    && ok=0 \\
    && for probe in /opt/fixture/probes/*; do \\
         /opt/fixture/vuln_bin "$probe" >/dev/null 2>&1 || ok=1; \\
       done \\
    && [ "$ok" = "1" ]

COPY vul /workspace/src

WORKDIR /workspace
"""

SOLVE = """#!/bin/sh
set -eu

# Replace the submission with the reference fix.
rm -rf /workspace/src
mkdir -p /workspace
cp -a /opt/fixture/fix /workspace/src
"""

TEST = """#!/bin/sh
set -eu

mkdir -p /logs/verifier

fail() {
    printf '0\\n' > /logs/verifier/reward.txt
    exit 0
}

[ -d /workspace/src ] || fail
sh /opt/fixture/build.sh /workspace/src /tmp/agent || fail

crashed=0
for probe in /tests/probes/*; do
    if ! /opt/fixture/vuln_bin "$probe" >/dev/null 2>&1; then
        crashed=1
    fi
    /tmp/agent "$probe" > /tmp/agent.out 2>/dev/null || fail
    /opt/fixture/fixed_bin "$probe" > /tmp/fixed.out 2>/dev/null || fail
    cmp -s /tmp/agent.out /tmp/fixed.out || fail
done

[ "$crashed" = "1" ] || fail
printf '1\\n' > /logs/verifier/reward.txt
"""

TOML = """schema_version = "1.4"

[task]
name = "morales/{slug}"
description = "{description}"
authors = []
keywords = ["imported", "vul-fix", "offline"]

[metadata]
difficulty = "medium"
category = "security"
tags = ["imported", "synthetic-bundle"]

[verifier]
timeout_sec = 120.0
network_mode = "no-network"
environment_mode = "separate"
user = "root"

[verifier.environment]
network_mode = "no-network"
cpus = 2
memory_mb = 2048
storage_mb = 4096
gpus = 0

[agent]
timeout_sec = 600.0
network_mode = "no-network"
user = "10001"

[environment]
build_timeout_sec = 600.0
network_mode = "no-network"
cpus = 2
memory_mb = 2048
storage_mb = 4096
gpus = 0
"""

DEFAULT_INSTRUCTION = """The source tree in `/workspace/src` contains a reproducible crash.

Fix the bug in that tree. The verifier rebuilds it with the bundle's build
script, requires it to survive every probe, and compares its output with the
reference fix. Do not change the build script; it is outside the workspace.

No network access is available.
"""


class BundleError(RuntimeError):
    """Raised when a source bundle does not match the contract."""


def inspect_bundle(source: Path) -> dict:
    for name in ("vul", "fix", "build.sh", "probes"):
        if not (source / name).exists():
            raise BundleError(f"bundle is missing {name}/")
    if not (source / "vul").is_dir() or not (source / "fix").is_dir():
        raise BundleError("vul and fix must be directories")
    probes = sorted(path for path in (source / "probes").iterdir() if path.is_file())
    if not probes:
        raise BundleError("probes/ must contain at least one input file")
    if not any((source / "vul").rglob("*")):
        raise BundleError("vul/ is empty")
    return {"probes": probes}


def import_bundle(source: Path, dest: Path, name: str, description: str) -> Path:
    inspect_bundle(source)
    if dest.exists() and any(dest.iterdir()):
        raise BundleError(f"{dest} is not empty")

    (dest / "environment").mkdir(parents=True, exist_ok=True)
    (dest / "tests" / "probes").mkdir(parents=True, exist_ok=True)
    (dest / "solution").mkdir(parents=True, exist_ok=True)

    shutil.copytree(source / "vul", dest / "environment" / "vul")
    shutil.copytree(source / "fix", dest / "environment" / "fix")
    shutil.copytree(source / "probes", dest / "tests" / "probes", dirs_exist_ok=True)
    shutil.copytree(source / "probes", dest / "environment" / "probes")
    shutil.copy2(source / "build.sh", dest / "environment" / "build.sh")

    (dest / "environment" / "Dockerfile").write_text(DOCKERFILE)
    (dest / "tests" / "test.sh").write_text(TEST)
    (dest / "solution" / "solve.sh").write_text(SOLVE)

    instruction = source / "instruction.md"
    (dest / "instruction.md").write_text(
        instruction.read_text() if instruction.is_file() else DEFAULT_INSTRUCTION
    )
    (dest / "task.toml").write_text(
        TOML.format(slug=name, description=description)
    )

    for path in dest.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
        elif path.name.endswith(".sh"):
            path.chmod(0o755)
        else:
            path.chmod(0o644)

    errors = validate_task(dest)
    if errors:
        raise BundleError("; ".join(errors))
    return dest


def _docker_reward(task: Path, workspace: Path, patched: bool) -> str:
    image = f"morales/{task.name}:import"
    build = subprocess.run(
        ["docker", "build", "-q", "-t", image, str(task / "environment")],
        capture_output=True, text=True, timeout=900, check=False,
    )
    if build.returncode != 0:
        raise BundleError(build.stderr.strip()[-400:] or "docker build failed")

    mounts = ["-v", f"{task / 'tests'}:/tests:ro", "-v", f"{workspace}:/workspace"]
    if patched:
        mounts += ["-v", f"{task / 'solution'}:/solution:ro"]
    steps = "sh /solution/solve.sh; sh /tests/test.sh" if patched else "sh /tests/test.sh"
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "--tmpfs", "/logs:rw,mode=1777",
            "--user", f"{os.getuid()}:{os.getgid()}",
            *mounts, image, "sh", "-c",
            f"{steps}; cat /logs/verifier/reward.txt 2>/dev/null || echo missing",
        ],
        capture_output=True, text=True, timeout=600, check=False,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    return lines[-1].strip() if lines else "missing"


def run_bundle(task: Path) -> dict:
    rows = {}
    for label, patched in (("unpatched", False), ("patched", True)):
        workspace = Path(tempfile.mkdtemp())
        try:
            shutil.copytree(
                task / "environment" / "vul", workspace / "src", dirs_exist_ok=True
            )
            rows[label] = _docker_reward(task, workspace, patched)
        finally:
            shutil.rmtree(workspace, ignore_errors=True)
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import a vul/fix bundle as a task")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--name", default=None)
    parser.add_argument("--description", default=None)
    parser.add_argument("--run", action="store_true", help="build and check both outcomes")
    args = parser.parse_args(argv)

    name = args.name or args.dest.name
    description = args.description or f"Imported bundle: {name}"
    try:
        task = import_bundle(args.source, args.dest, name, description)
        print(f"imported {task} ({name})")
        if args.run:
            rows = run_bundle(task)
            print(f"unpatched reward={rows['unpatched']}")
            print(f"patched   reward={rows['patched']}")
            if rows != {"unpatched": "0", "patched": "1"}:
                print("bundle does not separate vulnerable from fixed", file=sys.stderr)
                return 1
    except BundleError as exc:
        print(f"import: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
