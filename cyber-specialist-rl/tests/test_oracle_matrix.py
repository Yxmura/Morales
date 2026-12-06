"""Case-matrix oracle: value assertions, static rules, and failure modes."""

import json
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from harbor_security import oracle_matrix
from harbor_security.oracle_matrix import CaseError, evaluate, load_spec


def workspace(app: str) -> Path:
    directory = Path(tempfile.mkdtemp())
    (directory / "app.py").write_text(textwrap.dedent(app))
    return directory


def spec(cases, static=None) -> dict:
    return {"entry": "app.py", "cases": cases, "static": static or {}}


class AssertionTests(unittest.TestCase):
    def test_boolean_expect_uses_identity(self) -> None:
        target = workspace("def f():\n    return 1\n")
        report = evaluate(target, spec([{"call": "f", "expect": True}]))
        self.assertEqual(report["reward"], 0)

    def test_string_expect_and_contains(self) -> None:
        target = workspace('def f():\n    return "<p>ok</p>"\n')
        report = evaluate(
            target,
            spec([{"call": "f", "contains": ["<p>", "ok"]}]),
        )
        self.assertEqual(report["reward"], 1)

    def test_not_contains_catches_leak(self) -> None:
        target = workspace('def f():\n    return "<script>x</script>"\n')
        report = evaluate(target, spec([{"call": "f", "not_contains": ["<script>"]}]))
        self.assertEqual(report["reward"], 0)
        self.assertIn("<script>", report["cases"][0]["detail"])

    def test_raises_expectation(self) -> None:
        target = workspace("def f():\n    raise ValueError('no')\n")
        self.assertEqual(evaluate(target, spec([{"call": "f", "raises": True}]))["reward"], 1)
        self.assertEqual(evaluate(target, spec([{"call": "f", "expect": True}]))["reward"], 0)

    def test_missing_callable_fails(self) -> None:
        target = workspace("def f():\n    return True\n")
        self.assertEqual(evaluate(target, spec([{"call": "g"}]))["reward"], 0)

    def test_timeout_is_a_failure(self) -> None:
        target = workspace("import time\n\ndef f():\n    time.sleep(5)\n    return True\n")
        original = oracle_matrix.CALL_TIMEOUT_S
        oracle_matrix.CALL_TIMEOUT_S = 0.2
        try:
            started = time.monotonic()
            report = evaluate(target, spec([{"call": "f", "expect": True}]))
            elapsed = time.monotonic() - started
        finally:
            oracle_matrix.CALL_TIMEOUT_S = original
        self.assertEqual(report["reward"], 0)
        self.assertIn("TimeoutError", report["cases"][0]["detail"])
        self.assertLess(elapsed, 4.0)


class StaticRuleTests(unittest.TestCase):
    def test_require_needs_the_pattern(self) -> None:
        target = workspace("def f():\n    return True\n")
        report = evaluate(
            target,
            spec([{"call": "f"}], {"require": [{"file": "app.py", "pattern": "compare_digest"}]}),
        )
        self.assertEqual(report["reward"], 0)
        self.assertEqual(report["failed"], 1)

    def test_forbid_rejects_the_pattern(self) -> None:
        target = workspace("def f(sig):\n    return 'x' == sig\n")
        report = evaluate(
            target,
            spec([], {"forbid": [{"file": "app.py", "pattern": r"==\s*sig"}]}),
        )
        self.assertEqual(report["reward"], 0)

    def test_missing_file_fails_the_rule(self) -> None:
        target = workspace("def f():\n    return True\n")
        report = evaluate(
            target,
            spec([], {"require": [{"file": "other.py", "pattern": "x"}]}),
        )
        self.assertEqual(report["reward"], 0)


class SpecTests(unittest.TestCase):
    def test_spec_needs_cases(self) -> None:
        path = Path(tempfile.mkdtemp()) / "cases.json"
        path.write_text(json.dumps({"entry": "app.py"}))
        with self.assertRaises(CaseError):
            load_spec(path)

    def test_invalid_json_is_rejected(self) -> None:
        path = Path(tempfile.mkdtemp()) / "cases.json"
        path.write_text("{not json")
        with self.assertRaises(CaseError):
            load_spec(path)

    def test_report_shape(self) -> None:
        target = workspace("def f():\n    return 2\n")
        report = evaluate(target, spec([{"call": "f", "expect": 2}]))
        self.assertEqual(report["schema"], "cyber-oracle-matrix-v1")
        self.assertEqual(report["reward"], 1)
        self.assertTrue(report["passed"])


if __name__ == "__main__":
    unittest.main()
