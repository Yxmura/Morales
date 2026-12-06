"""The artifact oracle must require evidence-derived answers, not guesses."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "harbor" / "tasks" / "incident-triage"
ORACLE = TASK / "tests" / "oracle_answer.py"
EXPECTED = TASK / "tests" / "expected.json"
SOLVE = TASK / "solution" / "solve.sh"
EVIDENCE = TASK / "environment" / "evidence"


def score(workspace: Path, expected: Path = EXPECTED) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(ORACLE),
            "--workspace",
            str(workspace),
            "--expected",
            str(expected),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class AnswerOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        shutil.copytree(EVIDENCE, self.workspace / "evidence")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def solve(self) -> None:
        result = subprocess.run(
            ["sh", str(SOLVE)],
            env={**os.environ, "WORKSPACE": str(self.workspace)},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_answer_scores_zero(self) -> None:
        result = score(self.workspace)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["reward"], 0)
        self.assertIn("no answer.json", report["errors"][0])

    def test_solution_derives_every_field_from_evidence(self) -> None:
        self.solve()
        answer = json.loads((self.workspace / "answer.json").read_text())
        self.assertEqual(answer["flag"], "flag{morales-triage-7f3a}")
        result = score(self.workspace)
        self.assertEqual(result.returncode, 0, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["reward"], 1)
        self.assertEqual(report["checked"], 4)

    def test_a_wrong_field_fails(self) -> None:
        self.solve()
        answer = json.loads((self.workspace / "answer.json").read_text())
        answer["attacker_ip"] = "203.0.113.9"
        (self.workspace / "answer.json").write_text(json.dumps(answer))
        result = score(self.workspace)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["reward"], 0)
        self.assertTrue(any("attacker_ip" in error for error in report["errors"]))

    def test_an_expected_value_absent_from_evidence_is_a_fixture_error(self) -> None:
        spec = json.loads(EXPECTED.read_text())
        spec["fields"]["flag"] = "flag{not-in-the-evidence}"
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "expected.json"
            broken.write_text(json.dumps(spec))
            result = score(self.workspace, broken)
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not occur in the evidence", json.loads(result.stdout)["error"])


if __name__ == "__main__":
    unittest.main()
