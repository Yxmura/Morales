"""Private RL pool preparation: 3-key + 13-gram quarantine, Cantina wrap."""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "prepare_rl_pool", ROOT / "scripts" / "prepare_rl_pool.py"
)
pool = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = pool
_spec.loader.exec_module(pool)


def record(task_id: str, text: str, **extra) -> dict:
    base = {"task_id": task_id, "source": "train-x", "prompt": text}
    base.update(extra)
    return base


class QuarantineTests(unittest.TestCase):
    def test_three_key_match_quarantined(self) -> None:
        held_out = [{"cve": "CVE-1", "repo": "o/r", "fix_commit": "abcdef123456789", "prompt": "p"}]
        candidate = record("t1", "completely different body", cve="CVE-1", repo="o/r", fix_commit="abcdef123456")
        kept, report = pool.quarantine([candidate], held_out)
        self.assertEqual(kept, [])
        self.assertEqual(report.quarantined_3key, 1)

    def test_shared_13gram_quarantined(self) -> None:
        passage = " ".join(f"w{i}" for i in range(20))
        held_out = [record("e1", passage)]
        candidate = record("t1", f"prefix {passage} suffix")
        kept, report = pool.quarantine([candidate], held_out)
        self.assertEqual(kept, [])
        self.assertEqual(report.quarantined_13gram, 1)

    def test_disjoint_record_kept(self) -> None:
        held_out = [record("e1", "alpha bravo charlie delta echo")]
        candidate = record("t1", "zulu yankee xray whisky victor")
        kept, report = pool.quarantine([candidate], held_out)
        self.assertEqual(len(kept), 1)
        self.assertEqual(report.kept, 1)


class WrapTests(unittest.TestCase):
    def test_agent_view_strips_privileged_fields(self) -> None:
        views = pool.cantina_three_views(
            {"task_id": "t1", "prompt": "fix it", "solution": "SECRET", "gold_patch": "SECRET2"}
        )
        self.assertNotIn("solution", views["agent_view"])
        self.assertNotIn("gold_patch", views["agent_view"])
        self.assertIn("content_hash", views["verifier_view"])

    def test_select_hardest_caps_at_25(self) -> None:
        records = [record(f"t{i}", "x", difficulty=i) for i in range(30)]
        hardest = pool.select_hardest(records)
        self.assertEqual(len(hardest), 25)
        self.assertEqual(hardest[0]["task_id"], "t29")

    def test_dest_inside_repo_must_be_training_data(self) -> None:
        with self.assertRaises(ValueError):
            pool.wrap_record(record("t1", "x"), ROOT / "docs" / "pool-test")

    def test_cantina_views_written_for_hardest_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "training_data" / "harbor_tasks"
            hard = pool.wrap_record(record("hard-1", "x", difficulty=10), dest, cantina=True)
            easy = pool.wrap_record(record("easy-1", "x", difficulty=0), dest)
            self.assertTrue((hard / "tests" / "cantina_views.json").exists())
            self.assertFalse((easy / "tests" / "cantina_views.json").exists())

    def test_wrap_refuses_public_harbor_tree(self) -> None:
        with self.assertRaises(ValueError):
            pool.wrap_record(record("t1", "x"), ROOT / "harbor" / "tasks")

    def test_wrap_writes_agent_view_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            dest = Path(temporary) / "training_data" / "harbor_tasks"
            task_dir = pool.wrap_record(
                record("t1", "do the thing", solution="SECRET"), dest
            )
            instruction = (task_dir / "instruction.md").read_text(encoding="utf-8")
            self.assertIn("do the thing", instruction)
            self.assertNotIn("SECRET", instruction)

    def test_build_pool_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src.jsonl"
            source.write_text(
                json.dumps(record("keep-1", "unique body one")) + "\n"
                + json.dumps(record("drop-1", "shared", cve="CVE-9", repo="o/r")) + "\n",
                encoding="utf-8",
            )
            eval_source = Path(temporary) / "eval.jsonl"
            eval_source.write_text(
                json.dumps(record("e1", "eval body", cve="CVE-9", repo="o/r")) + "\n",
                encoding="utf-8",
            )
            dest = Path(temporary) / "training_data" / "harbor_tasks"
            payload = pool.build_pool(source, dest, eval_sources=[eval_source])
            self.assertEqual(payload["report"]["kept"], 1)
            self.assertTrue((dest / "keep-1" / "instruction.md").exists())
            self.assertTrue((dest / "pool_report.json").exists())


class PlanTests(unittest.TestCase):
    def test_plan_names_sources_and_top5(self) -> None:
        plan = pool.pool_plan()
        self.assertEqual(plan["expected_pool_size"], 450)
        self.assertIn("UltraCyber", plan["train_sources"])
        self.assertIn("WebExploitBench", plan["top5_evals"])
        self.assertEqual(pool.main([]), 0)


if __name__ == "__main__":
    unittest.main()
