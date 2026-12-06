"""Binary metadata inspection helper.

Metadata only: wraps ``file``, ``readelf``, and bounded ``strings`` to produce a
structured report for triage. It does not disassemble, patch, generate payloads,
or build ROP chains, and it never writes to the inspected file.

Optional analysis adapters (``ghidra_headless``, ``afl_fuzz``, ``rop_gadget``)
are *opt-in* with ``allow_analysis=True`` / ``--allow-analysis``. They only
report tool availability plus bounded, sanitized metadata summaries (counts and
first lines derived from :meth:`BinaryInspector.inspect`). The underlying
analyzers are never executed here: AFL would synthesize inputs, ROPgadget would
emit chains, and Ghidra headless can produce disassembly -- all out of scope for
this public, metadata-only scaffold.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = ["ADAPTERS", "BinaryConfig", "BinaryInspector"]

ADAPTERS: dict[str, dict[str, Any]] = {
    "ghidra_headless": {
        "binaries": ("analyzeHeadless", "analyzeHeadless.bat"),
        "description": "Ghidra headless analyzer availability (never invoked)",
    },
    "afl_fuzz": {
        "binaries": ("afl-fuzz", "afl-fuzz-fast"),
        "description": "AFL fuzzer availability (never invoked, no inputs generated)",
    },
    "rop_gadget": {
        "binaries": ("ROPgadget", "ropper"),
        "description": "ROP gadget tool availability (never invoked, no chains emitted)",
    },
}


@dataclass(frozen=True)
class BinaryConfig:
    sandbox_root: Path = field(default_factory=lambda: Path.cwd())
    max_bytes: int = 256 * 1024 * 1024
    timeout_s: float = 30.0
    max_strings: int = 500
    min_string_len: int = 6
    allow_analysis: bool = False
    analysis_max_lines: int = 20
    analysis_max_chars: int = 4_000

    def validate(self) -> None:
        if self.max_bytes <= 0 or self.timeout_s <= 0 or self.max_strings < 0:
            raise ValueError("invalid binary inspection limits")
        if self.analysis_max_lines < 0 or self.analysis_max_chars <= 0:
            raise ValueError("invalid analysis summary limits")


class BinaryInspector:
    """Collect read-only metadata about a local binary file."""

    def __init__(self, config: BinaryConfig | None = None) -> None:
        self.config = config or BinaryConfig()
        self.config.validate()

    def resolve(self, path: str | Path) -> Path:
        root = self.config.sandbox_root.resolve()
        candidate = (root / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
        if not candidate.is_relative_to(root):
            raise ValueError(f"path escapes sandbox root: {candidate}")
        if not candidate.is_file():
            raise ValueError(f"not a file: {candidate}")
        if candidate.stat().st_size > self.config.max_bytes:
            raise ValueError("file exceeds max_bytes")
        return candidate

    @staticmethod
    def _available(binary: str) -> str | None:
        return shutil.which(binary)

    @staticmethod
    def _sanitize(text: str) -> str:
        try:
            from pi_harness.sanitizer import sanitize_untrusted
        except ModuleNotFoundError:  # direct-script execution
            sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
            from pi_harness.sanitizer import sanitize_untrusted
        return sanitize_untrusted(text).text

    def _run(self, argv: list[str], *, cwd: Path) -> dict[str, Any]:
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
        try:
            proc = subprocess.run(
                argv,
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
                timeout=self.config.timeout_s,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"timeout: {argv[0]}"}
        return {
            "ok": proc.returncode == 0,
            "stdout": proc.stdout[:200_000],
            "stderr": proc.stderr[:8_000],
        }

    def inspect(self, path: str | Path) -> dict[str, Any]:
        """Return a metadata report for ``path`` (never modifies the file)."""
        target = self.resolve(path)
        report: dict[str, Any] = {
            "path": str(target),
            "size_bytes": target.stat().st_size,
            "tools": {},
        }
        if self._available("file"):
            report["tools"]["file"] = self._run(
                ["file", "-b", str(target)], cwd=target.parent
            )
        for name, args in (
            ("readelf_headers", ["-h"]),
            ("readelf_sections", ["-S"]),
            ("readelf_symbols", ["-sW"]),
        ):
            if self._available("readelf"):
                report["tools"][name] = self._run(
                    ["readelf", *args, str(target)], cwd=target.parent
                )
        if self._available("strings"):
            stdout = self._run(
                [
                    "strings",
                    "-n",
                    str(self.config.min_string_len),
                    str(target),
                ],
                cwd=target.parent,
            )
            lines = stdout.get("stdout", "").splitlines()
            stdout["stdout"] = "\n".join(lines[: self.config.max_strings])
            stdout["truncated"] = len(lines) > self.config.max_strings
            report["tools"]["strings"] = stdout

        for section in report["tools"].values():
            if isinstance(section, dict) and "stdout" in section:
                section["stdout"] = self._sanitize(section["stdout"])
        return report

    def adapter_status(self) -> dict[str, dict[str, Any]]:
        """Report availability of optional analysis binaries (no execution)."""
        status: dict[str, dict[str, Any]] = {}
        for name, spec in ADAPTERS.items():
            found = next(
                (binary for binary in spec["binaries"] if self._available(binary)),
                None,
            )
            status[name] = {
                "available": found is not None,
                "binary": found,
                "description": spec["description"],
            }
        return status

    def _metadata_summary(self, report: dict[str, Any]) -> dict[str, Any]:
        """Bounded counts/first lines from a metadata report, nothing else."""
        tools = report.get("tools", {})
        summary: dict[str, Any] = {
            "size_bytes": report.get("size_bytes", 0),
            "tool_count": len(tools),
            "tools": sorted(tools),
            "string_count": len(
                (tools.get("strings", {}).get("stdout", "") or "").splitlines()
            ),
            "strings_truncated": bool(tools.get("strings", {}).get("truncated", False)),
            "first_lines": {},
        }
        budget = self.config.analysis_max_chars
        for name in sorted(tools):
            output = tools[name].get("stdout", "") if isinstance(tools[name], dict) else ""
            lines = [self._sanitize(line)[:200] for line in output.splitlines()]
            lines = [line for line in lines if line.strip()][: self.config.analysis_max_lines]
            if not lines:
                continue
            joined = "\n".join(lines)
            if len(joined) > budget:
                joined = joined[:budget]
                budget = 0
            else:
                budget -= len(joined)
            summary["first_lines"][name] = joined
            if budget <= 0:
                break
        return summary

    def analyze(
        self,
        path: str | Path,
        adapter: str,
        *,
        report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return an opt-in, metadata-only summary for ``adapter``.

        Analysis adapters are disabled by default. When enabled, no analyzer is
        run: only availability and bounded counts/first lines are returned.
        """
        if adapter not in ADAPTERS:
            raise ValueError(f"unknown adapter: {adapter}")
        if not self.config.allow_analysis:
            return {
                "ok": False,
                "adapter": adapter,
                "disabled": True,
                "error": "analysis adapters are disabled; pass allow_analysis=True / --allow-analysis",
            }
        status = self.adapter_status()[adapter]
        metadata = report if report is not None else self.inspect(path)
        return {
            "ok": bool(status["available"]),
            "adapter": adapter,
            "available": status["available"],
            "binary": status["binary"],
            "path": metadata.get("path", str(self.resolve(path))),
            "summary": self._metadata_summary(metadata),
            "note": "metadata only; no analyzer was executed and no payload was generated",
        }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Inspect local binary metadata.")
    parser.add_argument("path", nargs="?", default=None)
    parser.add_argument("--sandbox-root", default=".")
    parser.add_argument(
        "--adapter",
        choices=tuple(ADAPTERS),
        default=None,
        help="opt-in metadata adapter (never runs the analyzer)",
    )
    parser.add_argument(
        "--allow-analysis",
        action="store_true",
        help="required to enable --adapter",
    )
    parser.add_argument(
        "--list-adapters",
        action="store_true",
        help="print adapter availability and exit",
    )
    args = parser.parse_args(argv)
    inspector = BinaryInspector(
        BinaryConfig(
            sandbox_root=Path(args.sandbox_root),
            allow_analysis=args.allow_analysis,
        )
    )
    try:
        if args.list_adapters:
            result: dict[str, Any] = {"adapters": inspector.adapter_status()}
        elif args.path is None:
            parser.error("path is required unless --list-adapters is used")
            return 2
        elif args.adapter:
            report = inspector.inspect(args.path)
            result = inspector.analyze(args.path, args.adapter, report=report)
        else:
            result = inspector.inspect(args.path)
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    if args.adapter and result.get("disabled"):
        print(json.dumps(result, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
