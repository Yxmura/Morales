"""Tests for the relative Markdown link and anchor checker."""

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
                [{"file": "README.md", "target": "nope.md", "kind": "file"}],
            )

    def test_existing_target_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "target.md").write_text("ok\n")
            (root / "README.md").write_text("[ok](target.md)\n")
            self.assertEqual(links.check(root), [])

    def test_same_file_anchor_must_match_a_heading(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            good = "# Intro\n\n[ok](#license)\n\n## License\n\ntext\n"
            (root / "README.md").write_text(good)
            self.assertEqual(links.check(root), [])

            bad = "[bad](#license)\n\n## Terms\n"
            (root / "README.md").write_text(bad)
            self.assertEqual(
                links.check(root),
                [{"file": "README.md", "target": "#license", "kind": "anchor"}],
            )

    def test_cross_file_anchor_must_match_a_heading(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "guide.md").write_text("## Install\n")
            (root / "README.md").write_text("[ok](guide.md#install)\n")
            self.assertEqual(links.check(root), [])

            (root / "README.md").write_text("[bad](guide.md#setup)\n")
            self.assertEqual(
                links.check(root),
                [
                    {
                        "file": "README.md",
                        "target": "guide.md#setup",
                        "kind": "anchor",
                    }
                ],
            )

    def test_html_image_src_must_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "banner.webp").write_bytes(b"image")
            (root / "README.md").write_text(
                '<p align="center"><img src="banner.webp" alt="banner"></p>\n'
            )
            self.assertEqual(links.check(root), [])

            (root / "README.md").write_text('<img src="missing.webp">\n')
            self.assertEqual(
                links.check(root),
                [
                    {
                        "file": "README.md",
                        "target": "missing.webp",
                        "kind": "file",
                    }
                ],
            )

    def test_headings_inside_code_fences_do_not_count(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "README.md").write_text(
                "```text\n## License\n```\n\n[fake](#license)\n"
            )
            self.assertEqual(
                links.check(root),
                [{"file": "README.md", "target": "#license", "kind": "anchor"}],
            )

    def test_punctuation_is_stripped_like_github(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "README.md").write_text(
                "## 10. Docs and contributions\n\n[x](#10-docs-and-contributions)\n"
            )
            self.assertEqual(links.check(root), [])

    def test_repository_docs_have_no_broken_links(self) -> None:
        self.assertEqual(links.check(ROOT), [])


if __name__ == "__main__":
    unittest.main()
