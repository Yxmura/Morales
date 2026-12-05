"""Static code-property-graph summaries with offline analyzer adapters.

The built-in summary is a filesystem inventory only: it executes no project
code. Optional adapters (``slither``, ``joern``, ``codeql``, ``vibecheck``) run
with a scrubbed environment, a timeout, and bounded, sanitized text output. No
vulnerability payload, patch, or exploit guidance is generated. Analyzer
binaries are imported lazily / discovered at call time; nothing is required for
the default :func:`inventory` path.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = ["ENGINES", "StaticConfig", "engine_summary", "inventory", "solidity_slither_summary"]

ENGINES: dict[str, dict[str, Any]] = {
    "slither": {
        "binaries": ("slither",),
        "args": (".", "--print", "human-summary"),
        "offline_flag": "--offline",
        "description": "Slither human-summary (offline)",
    },
    "joern": {
        "binaries": ("joern", "joern-cli"),
        "args": (".", "--summary"),
        "offline_flag": "--offline",
        "description": "Joern metadata summary (offline)",
    },
    "codeql": {
        "binaries": ("codeql",),
        "args": ("summary", "."),
        "offline_flag": "--offline",
        "description": "CodeQL CLI summary (offline)",
    },
    "vibecheck": {
        "binaries": (),
        "args": (),
        "offline_flag": None,
        "description": "Built-in offline inventory-derived summary",
    },
}

_SOURCE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".js", ".ts", ".go", ".rs",
    ".java", ".sol", ".vy",
}


def _sanitize(text: str) -> str:
    """Sanitize untrusted text, with a bootstrap for direct-script execution."""
    try:
        from pi_harness.sanitizer import sanitize_untrusted
    except ModuleNotFoundError:  # direct-script execution
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from pi_harness.sanitizer import sanitize_untrusted
    return sanitize_untrusted(text).text


@dataclass(frozen=True)
class StaticConfig:
    sandbox_root: Path = field(default_factory=lambda: Path.cwd())
    max_files: int = 20_000
    timeout_s: float = 120.0
    offline: bool = True
    max_summary_chars: int = 20_000
    max_summary_lines: int = 60
    max_error_chars: int = 8_000
    engine_args: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def validate(self) -> None:
        if self.max_files <= 0 or self.timeout_s <= 0:
            raise ValueError("max_files and timeout_s must be positive")
        if self.max_summary_chars <= 0 or self.max_summary_lines <= 0 or self.max_error_chars <= 0:
            raise ValueError("summary limits must be positive")
        unknown = set(self.engine_args) - set(ENGINES)
        if unknown:
            raise ValueError(f"unknown engines in engine_args: {sorted(unknown)}")


def _resolve(path: str | Path, root: Path) -> Path:
    resolved = (root / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError(f"path escapes sandbox root: {resolved}")
    return resolved


def inventory(path: str | Path, *, config: StaticConfig | None = None) -> dict[str, Any]:
    """Return a deterministic extension/count inventory of a source tree."""
    cfg = config or StaticConfig()
    cfg.validate()
    root = _resolve(path, cfg.sandbox_root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    extensions: Counter[str] = Counter()
    files = 0
    bytes_total = 0
    for entry in sorted(root.rglob("*")):
        if not entry.is_file():
            continue
        files += 1
        if files > cfg.max_files:
            raise ValueError(f"more than {cfg.max_files} files; narrow the path")
        if entry.suffix.lower() in _SOURCE_EXTENSIONS:
            extensions[entry.suffix.lower()] += 1
        bytes_total += entry.stat().st_size
    return {
        "root": str(root),
        "files": files,
        "source_files": sum(extensions.values()),
        "bytes": bytes_total,
        "extensions": dict(sorted(extensions.items())),
    }


def _bounded_summary(text: str, cfg: StaticConfig) -> str:
    """Return a sanitized, tail-bounded and line-bounded summary."""
    clean = _sanitize(text[-cfg.max_summary_chars :])
    lines = clean.splitlines()
    if len(lines) > cfg.max_summary_lines:
        omitted = len(lines) - cfg.max_summary_lines
        return "\n".join(lines[: cfg.max_summary_lines]) + f"\n[{omitted} lines omitted]"
    return clean


def solidity_slither_summary(
    project_dir: str | Path, *, config: StaticConfig | None = None
) -> dict[str, Any]:
    """Run Slither offline against a local Solidity project.

    Returns a sanitized ``human-summary`` payload or a structured error; it
    never emits exploit guidance.
    """
    cfg = config or StaticConfig()
    cfg.validate()
    root = _resolve(project_dir, cfg.sandbox_root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    slither = shutil.which("slither")
    if slither is None:
        return {"ok": False, "error": "slither-analyzer is not installed"}
    args = [slither, "."]
    if cfg.offline:
        args.append("--offline")
    args += ["--print", "human-summary"]
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    try:
        proc = subprocess.run(
            args,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=cfg.timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "slither timed out", "project": str(root)}

    return {
        "ok": proc.returncode == 0,
        "project": str(root),
        "returncode": proc.returncode,
        "summary": _bounded_summary(proc.stdout, cfg),
        "errors": _sanitize(proc.stderr[-cfg.max_error_chars :]),
    }


def engine_summary(
    project_dir: str | Path, engine: str, *, config: StaticConfig | None = None
) -> dict[str, Any]:
    """Return a bounded, sanitized, offline summary for ``engine``.

    Only analyzer metadata is returned: counts, status, and truncated first
    lines. The ``vibecheck`` engine is a built-in, subprocess-free inventory
    summary and does not require any external binary.
    """
    cfg = config or StaticConfig()
    cfg.validate()
    if engine not in ENGINES:
        raise ValueError(f"unknown engine: {engine}")
    root = _resolve(project_dir, cfg.sandbox_root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    spec = ENGINES[engine]

    if engine == "slither":
        result = solidity_slither_summary(project_dir, config=cfg)
        return {**result, "engine": "slither", "offline": cfg.offline}

    if engine == "vibecheck":
        inv = inventory(project_dir, config=cfg)
        payload = {
            "files": inv["files"],
            "source_files": inv["source_files"],
            "bytes": inv["bytes"],
            "extensions": inv["extensions"],
        }
        return {
            "ok": True,
            "engine": "vibecheck",
            "project": str(root),
            "builtin": True,
            "offline": True,
            "summary": _bounded_summary(json.dumps(payload, sort_keys=True), cfg),
        }

    binary = next((name for name in spec["binaries"] if shutil.which(name)), None)
    if binary is None:
        return {
            "ok": False,
            "engine": engine,
            "project": str(root),
            "offline": cfg.offline,
            "error": f"{engine} analyzer is not installed on PATH",
        }
    args = [binary, *spec["args"], *cfg.engine_args.get(engine, ())]
    if cfg.offline and spec["offline_flag"] and spec["offline_flag"] not in args:
        args.append(str(spec["offline_flag"]))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    try:
        proc = subprocess.run(
            args,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=cfg.timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "engine": engine,
            "project": str(root),
            "offline": cfg.offline,
            "error": f"{engine} timed out",
        }
    return {
        "ok": proc.returncode == 0,
        "engine": engine,
        "project": str(root),
        "returncode": proc.returncode,
        "offline": cfg.offline,
        "command": args,
        "summary": _bounded_summary(proc.stdout, cfg),
        "errors": _sanitize(proc.stderr[-cfg.max_error_chars :]),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Summarize a local source tree.")
    parser.add_argument("path")
    parser.add_argument("--slither", action="store_true", help="include Slither summary")
    parser.add_argument(
        "--engine",
        choices=tuple(ENGINES),
        default=None,
        help="offline engine adapter (joern, codeql, vibecheck, slither)",
    )
    parser.add_argument(
        "--engine-arg",
        action="append",
        default=None,
        help="extra argument for the selected engine (repeatable)",
    )
    parser.add_argument("--sandbox-root", default=".")
    args = parser.parse_args(argv)
    selected = args.engine or ("slither" if args.slither else None)
    engine_args = {selected: tuple(args.engine_arg)} if selected and args.engine_arg else {}
    config = StaticConfig(sandbox_root=Path(args.sandbox_root), engine_args=engine_args)
    try:
        result = inventory(args.path, config=config)
        if selected:
            result[selected] = engine_summary(args.path, selected, config=config)
            result["engine"] = selected
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
