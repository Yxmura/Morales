"""Evaluation runner specs, plan-only defaults, and Stage-3 cascade."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.run_evals import SPECS, main, plan_cascade, plan_run, run_benchmark


class SpecTests(unittest.TestCase):
    def test_all_specs_are_offline_and_unique(self) -> None:
        self.assertGreaterEqual(len(SPECS), 20)
        keys = [spec.key for spec in SPECS]
        self.assertEqual(len(keys), len(set(keys)))
        for spec in SPECS:
            spec.validate()
            self.assertEqual(spec.network_policy, "none")
            self.assertEqual(spec.license_status, "pending review")

    def test_plan_is_side_effect_free(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            plan = plan_run(SPECS[0], output_dir=temporary)
            self.assertEqual(plan["mode"], "plan")
            self.assertEqual(plan["network_policy"], "none")
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_execution_requires_authorization(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(PermissionError):
                run_benchmark("patch_eval", output_dir=temporary, execute=True)
            with self.assertRaises(ValueError):
                run_benchmark(
                    "patch_eval",
                    output_dir=temporary,
                    execute=True,
                    authorization=True,
                )

    def test_cascade_plan_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            plan = plan_cascade(output_dir=temporary)
            self.assertEqual(plan["schema"], "cyber-stage3-cascade-v1")
            self.assertFalse(plan["training_updates"])
            self.assertEqual(len(plan["stages"]), 4)

    def test_cli_list_groups_by_family(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(main(["--list"]), 0)
        output = buffer.getvalue()
        self.assertIn("total:", output)
        self.assertIn("patch", output.lower())


if __name__ == "__main__":
    unittest.main()
