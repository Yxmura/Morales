"""The bundle importer must emit a valid task and reject broken bundles."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from import_bundle import BundleError, import_bundle  # noqa: E402
from validate_harbor_tasks import validate_task  # noqa: E402

APP = """#include <stdio.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    unsigned char buf[8] = {0};
    size_t n = fread(buf, 1, 8, f);
    fclose(f);
    printf("%zu\\n", n);
    return 0;
}
"""

BROKEN = APP.replace('unsigned char buf[8] = {0};', 'unsigned char *buf = 0;')


def make_bundle(root: Path, *, probes: bool = True, fix: str = APP) -> Path:
    (root / "vul").mkdir(parents=True)
    (root / "fix").mkdir()
    (root / "probes").mkdir()
    (root / "vul" / "app.c").write_text(APP)
    (root / "fix" / "app.c").write_text(fix)
    (root / "build.sh").write_text(
        '#!/bin/sh\nset -eu\ncc -g -O0 -o "$2" "$1"/*.c\n'
    )
    if probes:
        (root / "probes" / "empty.bin").write_bytes(b"")
        (root / "probes" / "eight.bin").write_bytes(b"A" * 8)
    return root


class ImportTests(unittest.TestCase):
    def test_import_writes_a_valid_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = make_bundle(Path(tmp) / "bundle")
            dest = Path(tmp) / "task"
            task = import_bundle(source, dest, "imported-sample", "Imported sample")

            self.assertEqual(validate_task(task), [])
            for relative in (
                "environment/Dockerfile",
                "environment/build.sh",
                "environment/vul/app.c",
                "environment/fix/app.c",
                "tests/test.sh",
                "tests/probes/eight.bin",
                "solution/solve.sh",
                "instruction.md",
                "task.toml",
            ):
                self.assertTrue((task / relative).is_file(), relative)
            self.assertIn('name = "morales/imported-sample"', (task / "task.toml").read_text())
            # Files must be world-readable; the agent runs as uid 10001.
            self.assertTrue((task / "environment" / "fix" / "app.c").stat().st_mode & 0o044)

    def test_missing_probes_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = make_bundle(Path(tmp) / "bundle", probes=False)
            with self.assertRaises(BundleError):
                import_bundle(source, Path(tmp) / "task", "x", "x")

    def test_missing_build_script_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = make_bundle(Path(tmp) / "bundle")
            (source / "build.sh").unlink()
            with self.assertRaises(BundleError):
                import_bundle(source, Path(tmp) / "task", "x", "x")

    def test_non_empty_destination_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = make_bundle(Path(tmp) / "bundle")
            dest = Path(tmp) / "task"
            dest.mkdir()
            (dest / "keep.txt").write_text("x")
            with self.assertRaises(BundleError):
                import_bundle(source, dest, "x", "x")


if __name__ == "__main__":
    unittest.main()
