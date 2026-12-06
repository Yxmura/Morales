"""The HTTP oracle must separate the shipped app from its reference."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "harbor" / "tasks" / "web-idor-http"
ORACLE = TASK / "tests" / "oracle_http.py"
SCENARIO = TASK / "tests" / "scenario.json"
REFERENCE = TASK / "tests" / "reference" / "app.py"
VULNERABLE = TASK / "environment" / "app.py"


def run(candidate: Path, reference: Path = REFERENCE) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(ORACLE),
            "--candidate",
            str(candidate),
            "--reference",
            str(reference),
            "--scenario",
            str(SCENARIO),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


class HttpOracleTests(unittest.TestCase):
    def test_reference_passes_every_step(self) -> None:
        result = run(REFERENCE)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["reward"], 1)
        self.assertEqual(report["failures"], 0)
        self.assertEqual(report["checks"], 11)

    def test_vulnerable_app_fails_on_foreign_access(self) -> None:
        result = run(VULNERABLE)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["reward"], 0)
        failed = {step["name"] for step in report["steps"] if not step["ok"]}
        self.assertIn("alice cannot read bob's note", failed)
        self.assertIn("alice cannot delete bob's note", failed)
        # The leak message carries the note body, so the check is real.
        leak = next(step for step in report["steps"] if step["name"] == "alice cannot read bob's note")
        self.assertTrue(any("leaks" in error for error in leak["errors"]))

    def test_deny_everything_does_not_pass(self) -> None:
        source = REFERENCE.read_text()
        blanket = source.replace(
            '        self._send(200, {"id": note_id, "body": note["body"]})',
            '        self._send(404, {"error": "not found"})',
        )
        self.assertNotEqual(blanket, source)
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "app.py"
            candidate.write_text(blanket)
            result = run(candidate)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        failed = {step["name"] for step in report["steps"] if not step["ok"]}
        self.assertIn("alice reads her own note", failed)

    def test_a_server_that_never_starts_is_a_fixture_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "app.py"
            candidate.write_text("raise SystemExit(3)\n")
            result = run(candidate)
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertIn("did not become ready", report["error"])


if __name__ == "__main__":
    unittest.main()
