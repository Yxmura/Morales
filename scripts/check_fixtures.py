#!/usr/bin/env python3
"""Run every case-matrix fixture both ways: vulnerable and patched.

For each ``harbor/tasks/*/tests/cases.json`` this copies the shipped
``environment/app.py`` into a temporary workspace, runs the task's own oracle,
and requires ``reward=0``. It then applies ``solution/solve.sh`` to the same
workspace, reruns the oracle, and requires ``reward=1``. A fixture that passes
before the patch, or fails after it, is a broken gate.

Also checks that each bundle's vendored oracle matches the canonical copy in
``cyber-specialist-rl/harbor_security``. Service fixtures (``tests/scenario.json``)
run the same way on host: the vulnerable app must score 0 and the reference
must score 1, with the reference also sanity-checked by the oracle itself.

No Docker, no network, no GPU: these fixtures are pure Python.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "harbor" / "tasks"
CANONICAL_ORACLE = ROOT / "cyber-specialist-rl" / "harbor_security" / "oracle_matrix.py"
CANONICAL_HTTP_ORACLE = ROOT / "cyber-specialist-rl" / "harbor_security" / "http_diff_oracle.py"
CANONICAL_ANSWER_ORACLE = ROOT / "cyber-specialist-rl" / "harbor_security" / "answer_oracle.py"
TIMEOUT_S = 30.0


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _docker_reward(task: Path, workspace: Path, patched: bool) -> str:
    image = f"morales/{task.name}:check"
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
        capture_output=True, text=True, timeout=300, check=False,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    return lines[-1].strip() if lines else "missing"


def _build_image(task: Path) -> str:
    image = f"morales/{task.name}:check"
    result = subprocess.run(
        ["docker", "build", "-q", "-t", image, str(task / "environment")],
        capture_output=True, text=True, timeout=600, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[-400:] or "docker build failed")
    return image


def run_oracle(task: Path, workspace: Path) -> dict:
    result = subprocess.run(
        [
            sys.executable,
            str(task / "tests" / "oracle_matrix.py"),
            "--target",
            str(workspace),
            "--spec",
            str(task / "tests" / "cases.json"),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"reward": None, "error": result.stderr.strip() or result.stdout.strip()}
    report["error"] = result.stderr.strip()
    return report


def run_http_oracle(task: Path, workspace: Path) -> dict:
    result = subprocess.run(
        [
            sys.executable,
            str(task / "tests" / "oracle_http.py"),
            "--candidate",
            str(workspace / "app.py"),
            "--reference",
            str(task / "tests" / "reference" / "app.py"),
            "--scenario",
            str(task / "tests" / "scenario.json"),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"reward": None, "error": result.stderr.strip() or result.stdout.strip()}
    report["error"] = result.stderr.strip()
    return report


def check_http_task(task: Path, docker: bool = False) -> dict:
    name = task.name
    paths = {
        "scenario": task / "tests" / "scenario.json",
        "app": task / "environment" / "app.py",
        "reference": task / "tests" / "reference" / "app.py",
        "solve": task / "solution" / "solve.sh",
        "oracle": task / "tests" / "oracle_http.py",
    }
    row: dict = {"task": name, "ok": False, "detail": ""}

    for label, path in paths.items():
        if not path.is_file():
            row["detail"] = f"missing {label}: {path.relative_to(task)}"
            return row

    if digest(paths["oracle"]) != digest(CANONICAL_HTTP_ORACLE):
        row["detail"] = "vendored oracle differs from harbor_security/http_diff_oracle.py"
        return row

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        shutil.copy2(paths["app"], workspace / "app.py")
        os.chmod(workspace / "app.py", 0o644)

        if docker:
            try:
                _build_image(task)
            except RuntimeError as exc:
                row["detail"] = f"image build failed: {exc}"
                return row
            zero = _docker_reward(task, workspace, patched=False)
            one = _docker_reward(task, workspace, patched=True)
            if zero != "0" or one != "1":
                row["detail"] = f"docker rewards {zero!r}/{one!r}, expected 0/1"
                return row
        else:
            before = run_http_oracle(task, workspace)
            if before.get("reward") != 0:
                row["detail"] = f"unpatched reward={before.get('reward')} ({before.get('error', '')})"
                row["before"] = before
                return row

            env = {**os.environ, "WORKSPACE": str(workspace)}
            solved = subprocess.run(
                ["sh", str(paths["solve"])], env=env, capture_output=True, text=True,
                timeout=TIMEOUT_S, check=False,
            )
            if solved.returncode != 0:
                row["detail"] = f"solution failed: {solved.stderr.strip()}"
                return row

            after = run_http_oracle(task, workspace)
            if after.get("reward") != 1:
                row["detail"] = f"patched reward={after.get('reward')}"
                row["after"] = after
                return row

    spec = json.loads(paths["scenario"].read_text())
    row["ok"] = True
    row["cases"] = len(spec.get("steps", []))
    return row


def run_answer_oracle(task: Path, workspace: Path) -> dict:
    result = subprocess.run(
        [
            sys.executable,
            str(task / "tests" / "oracle_answer.py"),
            "--workspace",
            str(workspace),
            "--expected",
            str(task / "tests" / "expected.json"),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"reward": None, "error": result.stderr.strip() or result.stdout.strip()}
    report["error"] = result.stderr.strip()
    return report


def check_answer_task(task: Path, docker: bool = False) -> dict:
    name = task.name
    expected = task / "tests" / "expected.json"
    oracle = task / "tests" / "oracle_answer.py"
    solve = task / "solution" / "solve.sh"
    evidence = task / "environment" / "evidence"
    row: dict = {"task": name, "ok": False, "detail": ""}

    for path in (expected, oracle, solve):
        if not path.is_file():
            row["detail"] = f"missing {path.relative_to(task)}"
            return row
    if not evidence.is_dir():
        row["detail"] = "missing environment/evidence"
        return row

    if digest(oracle) != digest(CANONICAL_ANSWER_ORACLE):
        row["detail"] = "vendored oracle differs from harbor_security/answer_oracle.py"
        return row

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        shutil.copytree(evidence, workspace / "evidence")

        if docker:
            try:
                _build_image(task)
            except RuntimeError as exc:
                row["detail"] = f"image build failed: {exc}"
                return row
            zero = _docker_reward(task, workspace, patched=False)
            one = _docker_reward(task, workspace, patched=True)
            if zero != "0" or one != "1":
                row["detail"] = f"docker rewards {zero!r}/{one!r}, expected 0/1"
                return row
        else:
            before = run_answer_oracle(task, workspace)
            if before.get("reward") != 0:
                row["detail"] = f"unanswered reward={before.get('reward')} ({before.get('error', '')})"
                row["before"] = before
                return row

            env = {**os.environ, "WORKSPACE": str(workspace)}
            solved = subprocess.run(
                ["sh", str(solve)], env=env, capture_output=True, text=True,
                timeout=TIMEOUT_S, check=False,
            )
            if solved.returncode != 0:
                row["detail"] = f"solution failed: {solved.stderr.strip()}"
                return row

            after = run_answer_oracle(task, workspace)
            if after.get("reward") != 1:
                row["detail"] = f"solved reward={after.get('reward')} {after.get('errors', '')}"
                row["after"] = after
                return row

    spec = json.loads(expected.read_text())
    row["ok"] = True
    row["cases"] = len(spec.get("fields", {}))
    return row


def check_task(task: Path, docker: bool = False) -> dict:
    if (task / "tests" / "scenario.json").is_file():
        return check_http_task(task, docker)
    if (task / "tests" / "expected.json").is_file():
        return check_answer_task(task, docker)

    name = task.name
    cases = task / "tests" / "cases.json"
    app = task / "environment" / "app.py"
    solve = task / "solution" / "solve.sh"
    oracle = task / "tests" / "oracle_matrix.py"
    row: dict = {"task": name, "ok": False, "detail": ""}

    for path in (cases, app, solve, oracle):
        if not path.is_file():
            row["detail"] = f"missing {path.relative_to(task)}"
            return row

    if digest(oracle) != digest(CANONICAL_ORACLE):
        row["detail"] = "vendored oracle differs from harbor_security/oracle_matrix.py"
        return row

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        shutil.copy2(app, workspace / "app.py")

        if docker:
            try:
                _build_image(task)
            except RuntimeError as exc:
                row["detail"] = f"image build failed: {exc}"
                return row
            zero = _docker_reward(task, workspace, patched=False)
            one = _docker_reward(task, workspace, patched=True)
            if zero != "0" or one != "1":
                row["detail"] = f"docker rewards {zero!r}/{one!r}, expected 0/1"
                return row
            spec = json.loads(cases.read_text())
            row["ok"] = True
            row["cases"] = len(spec.get("cases", [])) + len(spec.get("sequence", []))
            return row

        before = run_oracle(task, workspace)
        if before.get("reward") != 0:
            row["detail"] = f"unpatched reward={before.get('reward')} ({before.get('error', '')})"
            row["before"] = before
            return row

        env = {**os.environ, "FIXTURE_DIR": str(task / "environment"), "WORKSPACE": str(workspace)}
        solved = subprocess.run(
            ["sh", str(solve)], env=env, capture_output=True, text=True,
            timeout=TIMEOUT_S, check=False,
        )
        if solved.returncode != 0:
            row["detail"] = f"solution failed: {solved.stderr.strip()}"
            return row

        after = run_oracle(task, workspace)
        if after.get("reward") != 1:
            row["detail"] = f"patched reward={after.get('reward')}"
            row["after"] = after
            return row

    spec = json.loads(cases.read_text())
    row["ok"] = True
    row["cases"] = len(spec.get("cases", [])) + len(spec.get("sequence", []))
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check both oracle outcomes")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--docker", action="store_true", help="build and run task images")
    args = parser.parse_args(argv)

    tasks = sorted(
        {path.parent.parent for path in TASKS.glob("*/tests/cases.json")}
        | {path.parent.parent for path in TASKS.glob("*/tests/scenario.json")}
        | {path.parent.parent for path in TASKS.glob("*/tests/expected.json")}
    )
    if not tasks:
        print("no case-matrix fixtures found", file=sys.stderr)
        return 1

    rows = [check_task(task, docker=args.docker) for task in tasks]
    failed = [row for row in rows if not row["ok"]]

    if args.json:
        print(json.dumps({"fixtures": rows, "failed": len(failed)}, indent=2))
    else:
        for row in rows:
            mark = "ok" if row["ok"] else "FAIL"
            detail = f"{row['cases']} cases" if row["ok"] else row["detail"]
            print(f"[{mark:4}] {row['task']:<20} {detail}")
            if not row["ok"] and args.verbose:
                print(json.dumps(row, indent=2))

    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
