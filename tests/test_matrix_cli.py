"""`python -m morales` prints and validates the matrix offline."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "morales", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class MatrixCliTests(unittest.TestCase):
    def test_json_matrix_has_the_450_mix(self) -> None:
        result = run("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["totals"]["tasks"], 450)
        self.assertEqual(data["totals"]["share"], 100.0)
        self.assertEqual(len(data["categories"]), 11)
        self.assertEqual(
            {bucket: values["tasks"] for bucket, values in data["buckets"].items()},
            {"wb": 252, "bb": 158, "code": 40},
        )

    def test_pool_json_matches_the_matrix(self) -> None:
        result = run("--pool", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["totals"]["tasks"], 450)
        self.assertEqual(data["totals"]["buckets"], {"wb": 252, "bb": 158, "code": 40})
        self.assertEqual(len(data["bundles"]), data["totals"]["bundles"])

    def test_check_tasks_accepts_the_repository(self) -> None:
        result = run("--check-tasks", "harbor/tasks")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("11 training categories", result.stdout)

    def test_check_tasks_rejects_an_unknown_category(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            task = Path(tmp) / "bad"
            task.mkdir()
            (task / "task.toml").write_text(
                '[task]\nname = "morales/bad"\n\n[metadata]\ncategory = "nope"\n'
            )
            result = run("--check-tasks", tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unknown category", result.stderr)


if __name__ == "__main__":
    unittest.main()
