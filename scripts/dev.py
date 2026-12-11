#!/usr/bin/env python3
"""One-command local verification for this repository.

`python3 scripts/dev.py check` runs every CPU-only gate that CI enforces:
compile checks, both unit-test suites, Harbor layout validation, the release
boundary, the launch guard, shell syntax, the Miles dry run, and the
evaluation planner. It needs only Python 3.11+ and bash; Docker gates are
separate so the default run stays fast and offline.

Usage:
    python3 scripts/dev.py check
    python3 scripts/dev.py check --verbose
    python3 scripts/dev.py check --json
    python3 scripts/dev.py list
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
SCAFFOLD = ROOT / "rl"
TIMEOUT_S = 600
DETAIL_LINES = 20

_SHELL_SCRIPTS = (
    "configs/miles_dsv4_colocate.sh",
    "configs/nebius_bootstrap.sh",
    "configs/stage3_cascade.sh",
    "harbor_security/scrub_git_and_mount.sh",
)


@dataclass(frozen=True)
class Check:
    """One subprocess gate."""

    name: str
    argv: tuple[str, ...]
    cwd: Path
    env: tuple[tuple[str, str], ...] = ()
    hint: str = ""
    requires: str | None = None


@dataclass
class Result:
    """Outcome of one check."""

    name: str
    status: str
    duration_s: float
    detail: str = ""


def build_checks(python: str | None = None) -> list[Check]:
    """Return the ordered list of local checks."""
    py = python or sys.executable
    # Resolve an absolute path: on Windows a bare "bash" hits the WSL launcher
    # in System32 first, which drops the environment block and POSIX paths.
    bash = shutil.which("bash") or "bash"
    checks = [
        Check(
            "compile (repo)",
            (py, "-m", "compileall", "-q", "rl", "scripts", "tests"),
            ROOT,
            hint="python3 -m compileall -q rl scripts tests",
        ),
        Check(
            "tests (workspace)",
            (py, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"),
            ROOT,
            hint="python3 -m unittest discover -s tests -p 'test_*.py'",
        ),
        Check(
            "compile (scaffold)",
            (py, "-m", "compileall", "-q", "."),
            SCAFFOLD,
            hint="(cd rl && python3 -m compileall -q .)",
        ),
        Check(
            "tests (scaffold)",
            (py, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"),
            SCAFFOLD,
            hint="(cd rl && python3 -m unittest discover -s tests)",
        ),
        Check(
            "harbor task layout",
            (py, "scripts/validate_harbor_tasks.py", "harbor/tasks"),
            ROOT,
            hint="python3 scripts/validate_harbor_tasks.py harbor/tasks",
        ),
        Check(
            "oracle fixtures",
            (py, "scripts/check_fixtures.py"),
            ROOT,
            hint="python3 scripts/check_fixtures.py",
        ),
        Check(
            "release boundary",
            (py, "scripts/check_public_artifacts.py"),
            ROOT,
            hint="python3 scripts/check_public_artifacts.py",
        ),
        Check(
            "docs links",
            (py, "scripts/check_docs_links.py"),
            ROOT,
            hint="python3 scripts/check_docs_links.py",
        ),
        Check(
            "launch guard",
            (py, "harbor_security/launch_guard.py", "--all"),
            SCAFFOLD,
            hint="(cd rl && python3 harbor_security/launch_guard.py --all)",
        ),
    ]
    for script in _SHELL_SCRIPTS:
        checks.append(
            Check(
                f"shell: {script}",
                (bash, "-n", script),
                SCAFFOLD,
                hint=f"(cd rl && bash -n {script})",
                requires="bash",
            )
        )
    checks.extend(
        [
            Check(
                "miles dry run",
                (bash, "configs/miles_dsv4_colocate.sh"),
                SCAFFOLD,
                env=(("DRY_RUN", "1"),),
                hint="(cd rl && DRY_RUN=1 bash configs/miles_dsv4_colocate.sh)",
                requires="bash",
            ),
            Check(
                "evaluation planner",
                (py, "eval/run_evals.py", "--list"),
                SCAFFOLD,
                hint="(cd rl && python3 eval/run_evals.py --list)",
            ),
        ]
    )
    return checks


def _doctor() -> int:
    """Print the local toolchain and whether the required pieces are present."""
    rows: list[tuple[str, str, bool, bool, str]] = []
    python_ok = sys.version_info >= (3, 11)
    rows.append(("python", sys.version.split()[0], python_ok, True, "3.11+"))
    bash = shutil.which("bash")
    rows.append(("bash", bash or "missing", bool(bash), True, "shell gates"))
    docker = shutil.which("docker")
    rows.append(("docker", docker or "missing", True, False, "make harbor"))
    try:
        import yaml  # type: ignore[import-not-found]

        yaml_version = str(getattr(yaml, "__version__", "installed"))
        rows.append(("pyyaml", yaml_version, True, False, "K8s structure"))
    except ImportError:
        rows.append(("pyyaml", "missing", True, False, "K8s structure"))

    width = max(len(name) for name, *_ in rows)
    for name, value, ok, required, note in rows:
        marker = "[ok]" if ok else "[!!]"
        suffix = "required" if required else "optional"
        print(f"{marker:5} {name.ljust(width)} {value:22} {suffix}: {note}")
    return 0 if all(ok for _, _, ok, required, _ in rows if required) else 1


def _tail(text: str, lines: int = DETAIL_LINES) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    return "\n".join(stripped.splitlines()[-lines:])


def run_check(check: Check) -> Result:
    """Execute one check and capture a bounded failure report."""
    if check.requires and shutil.which(check.requires) is None:
        return Result(check.name, "skip", 0.0, f"{check.requires} is not installed")

    environment = os.environ.copy()
    environment.update(dict(check.env))
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            check.argv,
            cwd=check.cwd,
            env=environment,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - started
        return Result(check.name, "fail", elapsed, f"timed out after {TIMEOUT_S}s")
    except OSError as exc:
        elapsed = time.perf_counter() - started
        return Result(check.name, "fail", elapsed, str(exc))

    elapsed = time.perf_counter() - started
    if completed.returncode == 0:
        return Result(
            check.name,
            "ok",
            elapsed,
            _tail(completed.stdout + "\n" + completed.stderr),
        )
    detail = _tail(completed.stdout + "\n" + completed.stderr)
    return Result(check.name, "fail", elapsed, detail)


def _format_line(result: Result, width: int) -> str:
    label = result.name.ljust(width)
    if result.status == "ok":
        return f"[ok]   {label} {result.duration_s:6.2f}s"
    if result.status == "skip":
        return f"[skip] {label} {result.detail}"
    return f"[fail] {label} {result.duration_s:6.2f}s"


def _print_summary(results: Sequence[Result], elapsed: float) -> None:
    passed = sum(1 for result in results if result.status == "ok")
    skipped = sum(1 for result in results if result.status == "skip")
    failed = sum(1 for result in results if result.status == "fail")
    parts = [f"{passed} passed"]
    if failed:
        parts.append(f"{failed} failed")
    if skipped:
        parts.append(f"{skipped} skipped")
    print(f"\n{', '.join(parts)} in {elapsed:.2f}s")
    if failed:
        print("Reproduce with: python3 scripts/dev.py check --verbose")
        print("Developer guide: docs/DEVELOPER_GUIDE.md")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dev.py",
        description="Run the CPU-only Morales verification suite.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="check",
        choices=("check", "list", "doctor"),
        help="check runs every gate; list prints them; doctor reports the toolchain",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="print captured output for passing checks too",
    )
    args = parser.parse_args(argv)

    if args.command == "doctor":
        return _doctor()

    checks = build_checks()
    if args.command == "list":
        width = max(len(check.name) for check in checks)
        for check in checks:
            requirement = f" (needs {check.requires})" if check.requires else ""
            print(f"{check.name.ljust(width)}{requirement}")
        return 0

    if sys.version_info < (3, 11):
        print("Python 3.11 or newer is required", file=sys.stderr)
        return 2

    started = time.perf_counter()
    width = max(len(check.name) for check in checks)
    results: list[Result] = []
    if not args.json:
        print(f"Morales local checks - Python {sys.version.split()[0]}")
    for check in checks:
        result = run_check(check)
        results.append(result)
        if args.json:
            continue
        print(_format_line(result, width))
        if result.status == "ok" and args.verbose and result.detail:
            print(result.detail)
        if result.status == "fail":
            if check.hint:
                print(f"       rerun: {check.hint}")
            if result.detail:
                for line in result.detail.splitlines():
                    print(f"       {line}")

    elapsed = time.perf_counter() - started
    failed = any(result.status == "fail" for result in results)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not failed,
                    "elapsed_s": round(elapsed, 3),
                    "checks": [
                        {
                            **asdict(result),
                            "detail": "" if result.status == "ok" else result.detail,
                        }
                        for result in results
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_summary(results, elapsed)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
