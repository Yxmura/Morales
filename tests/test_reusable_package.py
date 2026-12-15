"""Reusable-package contract: public API imports and the quickstart runs."""

import contextlib
import importlib
import importlib.util
import io
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PackageMetadataTests(unittest.TestCase):
    def test_pyproject_declares_reusable_core(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "morales")
        self.assertGreaterEqual(project["requires-python"], ">=3.11")
        self.assertNotIn("dependencies", project)  # stdlib-only core
        self.assertIn("torch", project["optional-dependencies"])
        packages = data["tool"]["setuptools"]["packages"]
        for expected in ("morales", "morales.trace", "morales.rl_contract", "trainer", "pi_harness"):
            self.assertIn(expected, packages)


class PublicApiTests(unittest.TestCase):
    def test_top_level_reusable_surface(self) -> None:
        morales = importlib.import_module("morales")
        for name in (
            "get_category",
            "plan_totals",
            "RewardConfig",
            "compute_r_total",
            "pprs_brier_post_process",
            "convert_with_echo_masks",
            "up_echo_loss",
        ):
            self.assertTrue(hasattr(morales, name), name)

    def test_trace_subpackage_matches_top_level(self) -> None:
        trace = importlib.import_module("morales.trace")
        morales = importlib.import_module("morales")
        self.assertIs(trace.convert_with_echo_masks, morales.convert_with_echo_masks)
        self.assertIs(trace.up_echo_loss, morales.up_echo_loss)

    def test_quickstart_runs_stdlib_only(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "morales_quickstart", ROOT / "examples" / "quickstart.py"
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(module.main(), 0)
        output = buffer.getvalue()
        self.assertIn("echo-masked tokens:", output)
        self.assertIn('"echo_loss"', output)


if __name__ == "__main__":
    unittest.main()
