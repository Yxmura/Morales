#!/usr/bin/env python3
"""Case-matrix oracle for behavioral bugs.

The differential oracle in this directory only scores bugs that crash or
diverge between two native builds. That covers memory safety and little else.
This oracle covers the other half: bugs whose correct behaviour is a value, a
logical decision, or an encoding choice. A task ships a ``cases.json`` and the
verifier calls the target with declared arguments.

Spec format::

    {
      "entry": "app.py",
      "cases": [
        {"name": "owner reads own doc", "call": "can",
         "args": {"actor": "alice", "action": "read", "resource": "doc:1"},
         "expect": true},
        {"name": "payload is escaped", "call": "render",
         "args": {"name": "<script>x</script>"},
         "not_contains": ["<script>"]},
        {"name": "tampered signature", "call": "verify",
         "args": {"message": "m", "signature": "00"}, "expect": false}
      ],
      "static": {
        "require": [{"file": "app.py", "pattern": "compare_digest"}],
        "forbid": [{"file": "app.py", "pattern": "==\\s*sig"}]
      }
    }

Assertions: ``expect`` (``is`` for booleans, ``==`` otherwise), ``contains``,
``not_contains``, ``raises``. Static rules are regex checks on submitted files.

Safety: the target module executes in this process, so run the oracle only
inside the verifier container. Calls are time-limited and the spec is size
capped. No network, no subprocesses.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import signal
import sys
import threading
from pathlib import Path
from typing import Any

__all__ = ["CaseError", "evaluate", "load_spec"]

MAX_SPEC_BYTES = 256 * 1024
CALL_TIMEOUT_S = 5.0


class CaseError(RuntimeError):
    """Raised when the spec itself is malformed."""


def load_spec(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) > MAX_SPEC_BYTES:
        raise CaseError(f"spec is larger than {MAX_SPEC_BYTES} bytes")
    try:
        spec = json.loads(data)
    except json.JSONDecodeError as exc:
        raise CaseError(f"spec is not valid JSON: {exc}") from exc
    if not isinstance(spec, dict):
        raise CaseError("spec must be an object")
    if not spec.get("entry"):
        raise CaseError("spec must name an entry file")
    cases = spec.get("cases", [])
    sequence = spec.get("sequence", [])
    if not isinstance(cases, list) or not isinstance(sequence, list):
        raise CaseError("cases and sequence must be lists")
    if not cases and not sequence:
        raise CaseError("spec must declare cases or a sequence")
    for step in cases + sequence:
        if not isinstance(step, dict):
            raise CaseError("every case and step must be an object")
    return spec


def _load_module(target: Path, entry: str):
    sys.dont_write_bytecode = True  # keep the workspace clean for the verifier
    path = target / entry
    if not path.is_file():
        raise CaseError(f"entry file not found: {entry}")
    sys.path.insert(0, str(target))
    spec = importlib.util.spec_from_file_location("oracle_target", path)
    if spec is None or spec.loader is None:
        raise CaseError(f"cannot import {entry}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Deadline:
    """Per-call wall-clock limit, so a hanging submission fails instead."""

    def __init__(self, seconds: float):
        self.seconds = seconds

    def __enter__(self):
        if hasattr(signal, "setitimer"):
            signal.signal(signal.SIGALRM, self._raise)
            signal.setitimer(signal.ITIMER_REAL, self.seconds)
        return self

    def __exit__(self, *exc: object) -> None:
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, 0)

    @staticmethod
    def _raise(_signum: int, _frame: object) -> None:
        raise TimeoutError("call exceeded the time limit")


def _call_limited(function: Any, args: dict[str, Any]) -> Any:
    """Call under the per-case limit, with and without setitimer."""
    if hasattr(signal, "setitimer"):
        with _Deadline(CALL_TIMEOUT_S):
            return function(**args)
    # Windows has no SIGALRM, so run the call on a thread we can abandon.
    outcome: dict[str, Any] = {}

    def worker() -> None:
        try:
            outcome["value"] = function(**args)
        except BaseException as error:  # noqa: BLE001 - re-raised for the caller
            outcome["error"] = error

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(CALL_TIMEOUT_S)
    if thread.is_alive():
        raise TimeoutError("call exceeded the time limit")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def _compare(actual: Any, case: dict[str, Any]) -> str | None:
    """Return a failure message, or None when the case passes."""
    if "expect" in case:
        expected = case["expect"]
        if isinstance(expected, bool):
            if actual is not expected:
                return f"expected {expected!r}, got {actual!r}"
        elif actual != expected:
            return f"expected {expected!r}, got {actual!r}"
    text = actual if isinstance(actual, str) else repr(actual)
    for needle in case.get("contains", []):
        if needle not in text:
            return f"output does not contain {needle!r}"
    for needle in case.get("not_contains", []):
        if needle in text:
            return f"output contains {needle!r}"
    return None


def _run_case(module: Any, case: dict[str, Any]) -> dict[str, Any]:
    name = case.get("name") or case.get("call") or "case"
    function_name = case.get("call")
    if not isinstance(function_name, str):
        return {"name": name, "ok": False, "detail": "case has no call"}
    function = getattr(module, function_name, None)
    if not callable(function):
        return {"name": name, "ok": False, "detail": f"missing callable {function_name}"}

    args = case.get("args") or {}
    if not isinstance(args, dict):
        return {"name": name, "ok": False, "detail": "args must be an object"}

    try:
        actual = _call_limited(function, args)
    except Exception as exc:  # noqa: BLE001 - any raise is a case outcome
        if case.get("raises"):
            return {"name": name, "ok": True}
        return {"name": name, "ok": False, "detail": f"raised {type(exc).__name__}: {exc}"}

    if case.get("raises"):
        return {"name": name, "ok": False, "detail": "expected an exception"}
    failure = _compare(actual, case)
    return {"name": name, "ok": failure is None, "detail": failure or ""}


def _check_static(target: Path, spec: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    static = spec.get("static") or {}
    if not isinstance(static, dict):
        raise CaseError("static must be an object")
    for kind in ("require", "forbid"):
        for rule in static.get(kind, []):
            pattern = rule.get("pattern")
            filename = rule.get("file")
            if not isinstance(pattern, str) or not isinstance(filename, str):
                raise CaseError("static rules need file and pattern strings")
            path = target / filename
            if not path.is_file():
                results.append(
                    {"name": f"{kind}:{filename}", "ok": False, "detail": "file missing"}
                )
                continue
            found = re.search(pattern, path.read_text(encoding="utf-8", errors="replace"))
            ok = bool(found) if kind == "require" else not found
            detail = rule.get("message", "")
            results.append(
                {"name": f"{kind}:{rule.get('message', pattern)}", "ok": ok, "detail": detail}
            )
    return results


def evaluate(target: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Run the sequence, the cases, and the static rules.

    ``sequence`` steps share one module instance, so session and privilege
    state carries between them. ``cases`` run afterwards and are independent.
    Reward is 1 only when every assertion passes.
    """
    module = _load_module(target, spec["entry"])
    sequence_results = [_run_case(module, step) for step in spec.get("sequence", [])]
    case_results = [_run_case(module, case) for case in spec.get("cases", [])]
    static_results = _check_static(target, spec)
    failures = [
        row for row in sequence_results + case_results + static_results if not row["ok"]
    ]
    return {
        "schema": "cyber-oracle-matrix-v1",
        "entry": spec["entry"],
        "sequence": sequence_results,
        "cases": case_results,
        "static": static_results,
        "failed": len(failures),
        "passed": not failures,
        "reward": 0 if failures else 1,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Case-matrix verifier")
    parser.add_argument("--target", type=Path, default=Path("/workspace"))
    parser.add_argument("--spec", type=Path, default=Path("/tests/cases.json"))
    parser.add_argument("--json", action="store_true", help="one-line JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = evaluate(args.target, load_spec(args.spec))
    except CaseError as exc:
        print(f"oracle: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, separators=(",", ":")))
    else:
        print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
