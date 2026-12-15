"""Lightweight Tool Probing (LTP) dummy-sandbox bank generator.

Produces a deterministic bank of *synthetic* probe cases so harness tools can
be smoke-tested without real targets, real vulnerabilities, or captured data.
Each case has a neutral input and an expected structural property (for example,
a text length), never an exploit outcome.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator, Sequence

__all__ = ["DummyProbe", "generate_bank", "load_bank"]

_SAMPLE_TOOLS = ("compact_context", "sanitizer", "inventory", "readelf")
_SAMPLE_WORDS = ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot")


@dataclass(frozen=True)
class DummyProbe:
    """A synthetic tool-probe case."""

    id: str
    tool: str
    input: str
    expected_min_chars: int
    network_required: bool = False
    notes: str = "synthetic; no target and no vulnerability"

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _synthetic_text(seed: int, index: int) -> str:
    digest = hashlib.sha256(f"{seed}:{index}".encode()).digest()
    words = [_SAMPLE_WORDS[b % len(_SAMPLE_WORDS)] for b in digest[:12]]
    return " ".join(words)


def generate_bank(
    output_dir: str | Path,
    *,
    seed: int = 20260101,
    count: int = 24,
) -> Path:
    """Write a deterministic dummy-sandbox bank to ``output_dir``.

    Returns the path of the generated JSONL file. The directory is created if
    needed; existing files with the same name are replaced.
    """
    if count <= 0:
        raise ValueError("count must be positive")
    root = Path(output_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    target = root / "ltp_bank.jsonl"
    with target.open("w", encoding="utf-8") as handle:
        for index in range(count):
            text = _synthetic_text(seed, index)
            probe = DummyProbe(
                id=f"ltp-{seed}-{index:04d}",
                tool=_SAMPLE_TOOLS[index % len(_SAMPLE_TOOLS)],
                input=text,
                expected_min_chars=max(1, len(text) // 2),
            )
            handle.write(json.dumps(probe.as_dict(), sort_keys=True) + "\n")
    return target


def load_bank(path: str | Path) -> Iterator[DummyProbe]:
    """Yield validated probes from a generated bank file."""
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            payload = json.loads(line)
            if not isinstance(payload, dict) or "id" not in payload:
                raise ValueError(f"invalid probe record at line {line_number}")
            yield DummyProbe(
                id=str(payload["id"]),
                tool=str(payload.get("tool", "unknown")),
                input=str(payload.get("input", "")),
                expected_min_chars=int(payload.get("expected_min_chars", 1)),
                network_required=bool(payload.get("network_required", False)),
                notes=str(payload.get("notes", "")),
            )


def check_bank(path: str | Path) -> dict[str, object]:
    """Validate a bank and report structural statistics only."""
    tools: dict[str, int] = {}
    total = 0
    for probe in load_bank(path):
        total += 1
        tools[probe.tool] = tools.get(probe.tool, 0) + 1
        if probe.network_required:
            raise ValueError(f"probe {probe.id} requires network")
    return {"total": total, "tools": dict(sorted(tools.items()))}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or check a dummy probe bank.")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("output_dir")
    gen.add_argument("--seed", type=int, default=20260101)
    gen.add_argument("--count", type=int, default=24)
    chk = sub.add_parser("check")
    chk.add_argument("path")
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            path = generate_bank(args.output_dir, seed=args.seed, count=args.count)
            print(json.dumps({"bank": str(path), "count": args.count}, indent=2))
        else:
            print(json.dumps(check_bank(args.path), indent=2))
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
