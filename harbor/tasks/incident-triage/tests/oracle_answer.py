#!/usr/bin/env python3
"""Score an analysis task by comparing a submitted answer with ground truth.

The workspace contains evidence files; the agent writes ``answer.json``. The
expected values live in the verifier, and every expected value must also occur
in the evidence, so the task is solvable by reading the artifacts and the
answer cannot be an unconstrained guess.

Usage::

    python3 answer_oracle.py --workspace /workspace --expected /tests/expected.json

Exit code 0 means reward 1; 1 means the submitted answer was missing, malformed,
or wrong; 2 means the fixture itself is inconsistent.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path


class OracleError(RuntimeError):
    """The fixture is inconsistent, not the submission."""


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise OracleError(f"cannot read {path}: {error}") from error


def evidence_text(workspace: Path, artifacts: list[str], decode: set[str]) -> str:
    parts = []
    for relative in artifacts:
        path = workspace / relative
        try:
            raw = path.read_bytes()
        except OSError as error:
            raise OracleError(f"missing evidence {relative}: {error}") from error
        if relative in decode:
            try:
                parts.append(base64.b64decode(raw).decode("utf-8", errors="replace"))
            except ValueError as error:
                raise OracleError(f"cannot decode {relative}: {error}") from error
        else:
            parts.append(raw.decode("utf-8", errors="replace"))
    return "\n".join(parts)


def score(workspace: Path, spec: dict) -> dict:
    fields = spec.get("fields")
    artifacts = spec.get("artifacts")
    if not isinstance(fields, dict) or not fields or not isinstance(artifacts, list):
        raise OracleError("expected.json needs non-empty 'fields' and 'artifacts'")

    corpus = evidence_text(workspace, artifacts, set(spec.get("decode", [])))
    for name, value in fields.items():
        if not isinstance(value, str) or value not in corpus:
            raise OracleError(f"expected value for {name} does not occur in the evidence")

    answer_path = workspace / spec.get("answer", "answer.json")
    try:
        submitted = json.loads(answer_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"reward": 0, "errors": [f"no {answer_path.name} submitted"]}
    except (OSError, json.JSONDecodeError) as error:
        return {"reward": 0, "errors": [f"unreadable answer: {error}"]}
    if not isinstance(submitted, dict):
        return {"reward": 0, "errors": ["answer must be a JSON object"]}

    errors = []
    for name, value in fields.items():
        got = submitted.get(name)
        if got != value:
            errors.append(f"{name}: {got!r}, expected {value!r}")
    return {
        "reward": 0 if errors else 1,
        "checked": len(fields),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--expected", type=Path, required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        report = score(args.workspace.resolve(), load_json(args.expected))
    except OracleError as error:
        print(json.dumps({"error": str(error)}))
        return 2

    if args.json:
        print(json.dumps(report))
    else:
        print(f"reward={report['reward']}")
        for error in report["errors"]:
            print(f"  {error}")
    return 0 if report["reward"] == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
