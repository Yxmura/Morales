"""Tests for the relative Markdown link checker."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "morales_docs_links", ROOT / "scripts" / "check_docs_links.py"
)
assert SPEC and SPEC.loader
links = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = links
SPEC.loader.exec_module(links)


class DocsLinkTests(unittest.TestCase):
    def test_extracts_relative_links_only(self) -> None:
        text = (
            "[a](docs/a.md) [b](https://example.com) [c](#anchor) "
            "[d](<path with space.md>) [e](docs/b.md#section)"
        )
        self.assertEqual(
            links.link_targets(text),
            ["docs/a.md", "path with space.md", "docs/b.md"],
        )

    def test_missing_target_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "README.md").write_text("[missing](nope.md)\n")
            self.assertEqual(
                links.check(root),
                [{"file": "README.md", "target": "nope.md"}],
            )

    def test_existing_target_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "target.md").write_text("ok\n")
            (root / "README.md").write_text("[ok](target.md)\n")
            self.assertEqual(links.check(root), [])

    def test_repository_docs_have_no_broken_links(self) -> None:
        self.assertEqual(links.check(ROOT), [])


if __name__ == "__main__":
    unittest.main()
