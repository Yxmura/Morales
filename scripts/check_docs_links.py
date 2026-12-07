#!/usr/bin/env python3
"""Fail when a relative Markdown link or a heading anchor does not resolve.

The repository is read mostly through GitHub, where a dead link is invisible
until a reviewer clicks it. This check is stdlib-only, skips external URLs,
checks that every relative path exists, including raw ``<img src="...">``
banners, and checks that every ``#fragment`` or
``file.md#fragment`` matches a heading slug in the target file the way GitHub
builds it. It reports each problem with the file that contains it.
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
_SAME_FILE_ANCHOR = re.compile(r"\]\(#([\w-]+)\)")
_FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
_HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*$", re.MULTILINE)
_INLINE_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_IMG_SRC = re.compile(r"<img\b[^>]*?\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)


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


def image_targets(text: str) -> list[str]:
    """Return the relative ``src`` of every raw HTML image in one document."""
    targets: list[str] = []
    for raw in _IMG_SRC.findall(text):
        value = raw.strip()
        if not value or _SCHEME.match(value) or value.startswith("//"):
            continue
        targets.append(value.split("#", 1)[0])
    return targets


def heading_slugs(text: str) -> set[str]:
    """Return the GitHub-style anchors the headings in one document produce."""
    body = _FENCE.sub("", text)
    slugs: set[str] = set()
    for title in _HEADING.findall(body):
        cleaned = _INLINE_LINK.sub(r"\1", title)
        cleaned = re.sub(r"[`*_]", "", cleaned).strip().lower()
        cleaned = re.sub(r"[^\w\s-]", "", cleaned).replace(" ", "-")
        if cleaned:
            slugs.add(cleaned)
    return slugs


def anchor_targets(text: str) -> list[tuple[str | None, str]]:
    """Return ``(file or None, anchor)`` for every fragment link in one document."""
    targets: list[tuple[str | None, str]] = []
    for raw in _LINK.findall(text):
        value = raw.strip()
        if _SCHEME.match(value) or "#" not in value:
            continue
        path_part, _, anchor = value.partition("#")
        if anchor:
            targets.append((path_part or None, anchor))
    for anchor in _SAME_FILE_ANCHOR.findall(text):
        targets.append((None, anchor))
    return targets


def check(root: Path) -> list[dict[str, str]]:
    """Return one problem per broken link or anchor."""
    problems: list[dict[str, str]] = []
    for path in markdown_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        name = path.relative_to(root).as_posix()
        for target in link_targets(text) + image_targets(text):
            if not (path.parent / target).exists():
                problems.append({"file": name, "target": target, "kind": "file"})
        seen: set[tuple[str | None, str]] = set()
        for target_file, anchor in anchor_targets(text):
            if (target_file, anchor) in seen:
                continue
            seen.add((target_file, anchor))
            absolute = path if target_file is None else path.parent / target_file
            label = f"#{anchor}" if target_file is None else f"{target_file}#{anchor}"
            if not absolute.is_file():
                problems.append({"file": name, "target": label, "kind": "file"})
                continue
            if absolute == path:
                slugs = heading_slugs(text)
            else:
                slugs = heading_slugs(
                    absolute.read_text(encoding="utf-8", errors="replace")
                )
            if anchor not in slugs:
                problems.append({"file": name, "target": label, "kind": "anchor"})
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
            noun = "missing heading anchor" if problem["kind"] == "anchor" else "missing link target"
            print(f"{problem['file']}: {noun} {problem['target']!r}")
        if problems:
            print(f"{len(problems)} broken link(s)")
        else:
            print("All relative Markdown links and anchors resolve.")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
