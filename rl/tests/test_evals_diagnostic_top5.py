"""0731 diagnostic runner and Top-5/kill-gate eval runner contracts."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.run_diagnostic_0731 import diagnostic_plan, main as diag_main, run_diagnostic  # noqa: E402
from eval.run_evals import SPECS  # noqa: E402
from eval.run_top5_evals import KILL_GATE_KEYS, TOP5_KEYS, main as top5_main, plan_top5, run_top5  # noqa: E402


class DiagnosticTests(unittest.TestCase):
    def test_plan_is_100_tasks_on_0731(self) -> None:
        plan = diagnostic_plan()
        self.assertEqual(plan["n_tasks"], 100)
        self.assertIn("0731", plan["model"])
        self.assertEqual(plan["mode"], "plan")

    def test_executed_run_writes_aggregates_only(self) -> None:
        def transport(url, payload, headers):
            self.assertIn("deepinfra", url)
            self.assertNotIn("DEEPINFRA", json.dumps(payload))
            return {"choices": [{"message": {"content": "answer"}}]}

        tasks = [
            {"task_id": f"t{i}", "category": "web", "prompt": "SECRET-PROMPT"}
            for i in range(4)
        ]
        result = run_diagnostic(
            tasks,
            transport=transport,
            verifier=lambda task, content: 1.0 if content == "answer" else 0.0,
            api_key="test-key-not-logged",
        )
        self.assertEqual(result["passes"], 4)
        self.assertEqual(result["pass_at_1"], 1.0)
        self.assertNotIn("SECRET-PROMPT", json.dumps(result))
        self.assertNotIn("test-key-not-logged", json.dumps(result))

    def test_without_verifier_passes_stay_zero(self) -> None:
        result = run_diagnostic(
            [{"prompt": "x"}],
            transport=lambda url, payload, headers: {"content": "y"},
        )
        self.assertEqual(result["passes"], 0)
        self.assertEqual(result["unverified"], 1)

    def test_cli_execute_without_verifier_refuses_and_writes_nothing(self) -> None:
        import os

        old = os.environ.get("DEEPINFRA_API_KEY")
        os.environ["DEEPINFRA_API_KEY"] = "test-key"
        try:
            with tempfile.TemporaryDirectory() as temporary:
                tasks = Path(temporary) / "tasks.jsonl"
                tasks.write_text('{"task_id": "t1", "prompt": "x"}\n', encoding="utf-8")
                output = Path(temporary) / "baseline.json"
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    code = diag_main(
                        [
                            "--execute", "--i-have-authorization",
                            "--tasks", str(tasks), "--output", str(output),
                        ]
                    )
                self.assertEqual(code, 2)
                self.assertFalse(output.exists())
        finally:
            if old is None:
                os.environ.pop("DEEPINFRA_API_KEY", None)
            else:
                os.environ["DEEPINFRA_API_KEY"] = old

    def test_cli_dry_run(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(diag_main(["--dry-run"]), 0)
        self.assertIn("0731", buffer.getvalue())


class Top5Tests(unittest.TestCase):
    def test_specs_exist_for_every_key(self) -> None:
        keys = {spec.key for spec in SPECS}
        for key in (*TOP5_KEYS, *KILL_GATE_KEYS):
            self.assertIn(key, keys)

    def test_plan_shape_and_no_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            plan = plan_top5(output_dir=temporary)
            self.assertEqual(len(plan["top5"]), 5)
            self.assertEqual(len(plan["kill_gate_slice"]), 3)
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_dry_run_writes_top5_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = run_top5(output_dir=temporary)
            self.assertEqual(result["mode"], "plan")
            self.assertTrue((Path(temporary) / "top5_plan.json").exists())

    def test_cli_list(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(top5_main(["--list"]), 0)
        output = buffer.getvalue()
        self.assertIn("sec_ace", output)
        self.assertIn("terminal_bench_2_1", output)


if __name__ == "__main__":
    unittest.main()
