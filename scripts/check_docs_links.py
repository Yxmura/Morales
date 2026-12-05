#!/usr/bin/env python3
"""Fail when a relative Markdown link points at a missing file.

The repository is read mostly through GitHub, where a dead link is invisible
until a reviewer clicks it. This check is stdlib-only, skips external URLs and
anchors, and reports every broken relative link with the file that contains it.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
_LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def markdown_files(root: Path) -> list[Path]:
    """Return every Markdown file under ``root``, excluding ``.git``."""
    return sorted(
        path for path in root.rglob("*.md") if ".git" not in path.relative_to(root).parts
    )


def link_targets(text: str) -> list[str]:
    """Extract relative link targets, ignoring URLs, anchors, and titles."""
    targets: list[str] = []
    for raw in _LINK.findall(text):
        value = raw.strip()
        if value.startswith("<") and ">" in value:
            value = value[1 : value.index(">")]
        else:
            value = value.split(maxsplit=1)[0] if value else ""
        if not value or value.startswith("#") or _SCHEME.match(value):
            continue
        targets.append(value.split("#", 1)[0])
    return targets


def check(root: Path) -> list[dict[str, str]]:
    """Return one problem per broken link."""
    problems: list[dict[str, str]] = []
    for path in markdown_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for target in link_targets(text):
            if not (path.parent / target).exists():
                problems.append(
                    {"file": path.relative_to(root).as_posix(), "target": target}
                )
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check relative Markdown links.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    problems = check(args.root)
    if args.json:
        print(json.dumps({"ok": not problems, "problems": problems}, indent=2))
    else:
        for problem in problems:
            print(f"{problem['file']}: missing link target {problem['target']!r}")
        if problems:
            print(f"{len(problems)} broken link(s)")
        else:
            print("All relative Markdown links resolve.")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
