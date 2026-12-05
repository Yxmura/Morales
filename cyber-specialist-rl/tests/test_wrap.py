"""Harbor bundle wrapper: sanitized skeleton, source exclusion, dry run."""

import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from harbor_security.wrap_harbor_bundle import BundleConfig, wrap_bundle


class BundleWrapperTests(unittest.TestCase):
    def make_source(self, root: Path) -> Path:
        source = root / "source"
        source.mkdir(parents=True)
        (source / "app.txt").write_text("local fixture\n", encoding="utf-8")
        (source / ".git").mkdir()
        (source / ".git" / "config").write_text("private\n", encoding="utf-8")
        (source / "__pycache__").mkdir()
        (source / "__pycache__" / "x.pyc").write_bytes(b"bytecode")
        (source / "nested").mkdir()
        (source / "nested" / "y.pyc").write_bytes(b"bytecode")
        return source

    def test_dry_run_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            out = root / "out"
            report = wrap_bundle(
                BundleConfig(source=source, output=out, task_id="demo"),
                dry_run=True,
            )
            self.assertTrue(report.dry_run)
            self.assertFalse(out.exists())
            self.assertIn(".git", report.excluded)

    def test_skeleton_declares_offline_phases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            out = root / "out"
            report = wrap_bundle(
                BundleConfig(source=source, output=out, task_id="demo"),
                dry_run=False,
            )
            self.assertFalse(report.copied_source)
            config = tomllib.loads(
                (out / "demo" / "task.toml").read_text(encoding="utf-8")
            )
            self.assertEqual(config["environment"]["network_mode"], "no-network")
            self.assertEqual(config["environment"]["gpus"], 0)
            self.assertEqual(config["verifier"]["environment_mode"], "separate")
            self.assertEqual(
                config["verifier"]["environment"]["network_mode"], "no-network"
            )
            self.assertTrue((out / "demo" / "tests" / "test.sh").is_file())
            self.assertFalse((out / "demo" / "src").exists())

    def test_include_source_excludes_vcs_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            out = root / "out"
            report = wrap_bundle(
                BundleConfig(
                    source=source,
                    output=out,
                    task_id="demo",
                    include_source=True,
                ),
                dry_run=False,
            )
            self.assertTrue(report.copied_source)
            copied = out / "demo" / "src"
            self.assertTrue((copied / "app.txt").is_file())
            self.assertFalse((copied / ".git").exists())
            self.assertFalse((copied / "__pycache__").exists())
            self.assertFalse((copied / "nested" / "y.pyc").exists())
            self.assertIn(".git", report.excluded)

    def test_include_source_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            outside = root / "outside.txt"
            outside.write_text("not part of the task\n", encoding="utf-8")
            link = source / "outside-link.txt"
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest("symlinks unavailable")
            out = root / "out"
            report = wrap_bundle(
                BundleConfig(
                    source=source,
                    output=out,
                    task_id="demo",
                    include_source=True,
                ),
                dry_run=False,
            )
            self.assertIn("outside-link.txt", report.excluded)
            self.assertFalse((out / "demo" / "src" / "outside-link.txt").exists())

    def test_rejects_unsafe_task_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            with self.assertRaises(ValueError):
                wrap_bundle(
                    BundleConfig(source=source, output=root / "out", task_id="../escape")
                )

    def test_refuses_non_empty_output_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.make_source(root)
            out = root / "out"
            out.mkdir()
            (out / "occupied.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                wrap_bundle(BundleConfig(source=source, output=out, task_id="demo"))


if __name__ == "__main__":
    unittest.main()
