"""Tests for the developer entry point in ``scripts/dev.py``."""

import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("morales_dev", ROOT / "scripts" / "dev.py")
assert SPEC and SPEC.loader
dev = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = dev
SPEC.loader.exec_module(dev)


class DevRunnerTests(unittest.TestCase):
    def test_checks_cover_the_documented_gates(self) -> None:
        names = [check.name for check in dev.build_checks()]
        for required in (
            "compile (repo)",
            "tests (workspace)",
            "tests (scaffold)",
            "harbor task layout",
            "release boundary",
            "docs links",
            "launch guard",
            "miles dry run",
        ):
            self.assertIn(required, names)

    def test_list_prints_without_running(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(dev.main(["list"]), 0)
        text = output.getvalue()
        self.assertIn("launch guard", text)
        self.assertIn("tests (scaffold)", text)

    def test_doctor_reports_the_toolchain(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(dev.main(["doctor"]), 0)
        text = output.getvalue()
        self.assertIn("python", text)
        self.assertIn("required", text)

    def test_failure_keeps_the_error_tail(self) -> None:
        check = dev.Check(
            "intentional failure",
            (sys.executable, "-c", "import sys; print('boom', file=sys.stderr); sys.exit(3)"),
            ROOT,
        )
        result = dev.run_check(check)
        self.assertEqual(result.status, "fail")
        self.assertIn("boom", result.detail)


if __name__ == "__main__":
    unittest.main()
