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
FILE_TASK = ROOT / "harbor" / "tasks" / "web-file-traversal"


def run_task(task: Path, candidate: Path, reference: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(task / "tests" / "oracle_http.py"),
            "--candidate",
            str(candidate),
            "--reference",
            str(reference),
            "--scenario",
            str(task / "tests" / "scenario.json"),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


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

    def test_file_service_fixture_separates(self) -> None:
        vulnerable = run_task(
            FILE_TASK, FILE_TASK / "environment" / "app.py", FILE_TASK / "tests" / "reference" / "app.py"
        )
        reference = run_task(
            FILE_TASK,
            FILE_TASK / "tests" / "reference" / "app.py",
            FILE_TASK / "tests" / "reference" / "app.py",
        )
        self.assertEqual(vulnerable.returncode, 1, vulnerable.stdout)
        self.assertEqual(reference.returncode, 0, reference.stdout)
        failures = {
            step["name"]
            for step in json.loads(vulnerable.stdout)["steps"]
            if not step["ok"]
        }
        self.assertIn("parent traversal is denied", failures)
        self.assertIn("encoded traversal is denied", failures)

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
