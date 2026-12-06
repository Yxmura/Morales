"""Adapters emit the same strict TaskRecord as the private pipeline."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))

from harbor_security.ingest.adapters.harbor_task import record_from_task  # noqa: E402
from harbor_security.ingest.manifest import load_manifest  # noqa: E402
from morales.schema import SchemaError  # noqa: E402


class HarborAdapterTests(unittest.TestCase):
    def task(self, category: str = "wb_memory_safety", supplemental: bool = False) -> Path:
        directory = Path(tempfile.mkdtemp())
        (directory / "task.toml").write_text(
            "[task]\n"
            'name = "morales/example"\n'
            "\n[metadata]\n"
            f'category = "{category}"\n'
            f'supplemental = {"true" if supplemental else "false"}\n'
        )
        return directory

    def test_reads_manifest_into_a_record(self) -> None:
        record = record_from_task(self.task())
        self.assertEqual(record.task_id, "morales__example")
        self.assertEqual(record.vul_image, "morales/example:vul")
        self.assertEqual(record.category, "wb_memory_safety")

    def test_supplemental_fixture_is_not_a_training_task(self) -> None:
        with self.assertRaises(ValueError):
            record_from_task(self.task(supplemental=True))

    def test_unknown_category_is_rejected(self) -> None:
        with self.assertRaises(SchemaError):
            record_from_task(self.task(category="wb_nope"))


class ManifestTests(unittest.TestCase):
    def payload(self, **overrides) -> dict:
        base = {
            "task_id": "t1",
            "category": "wb_app_patch",
            "y_gt": 1,
            "is_fix_negative": False,
            "vul_image": "a:vul",
            "fix_image": "a:fix",
            "expected_cvss4_constraints": {"AV": "N"},
        }
        base.update(overrides)
        return base

    def write(self, lines: list[str]) -> Path:
        path = Path(tempfile.mkdtemp()) / "train.jsonl"
        path.write_text("\n".join(lines) + "\n")
        return path

    def test_blank_and_comment_lines_are_skipped(self) -> None:
        path = self.write(["# comment", "", json.dumps(self.payload())])
        records = load_manifest(path)
        self.assertEqual(len(records), 1)

    def test_error_names_the_line(self) -> None:
        path = self.write([json.dumps(self.payload()), '{"task_id": "broken"}'])
        with self.assertRaises(ValueError) as caught:
            load_manifest(path)
        self.assertIn(":2:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
