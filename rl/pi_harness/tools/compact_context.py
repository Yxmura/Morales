"""Deterministic context compaction for long tool output.

No model call is made. This implements a "MEMENTO + SCoRe" style budget:

* ``max_tokens`` defaults to ``24576`` (overridable via ``HARBOR_MAX_SEQ_LEN``)
  and ``max_turns`` defaults to ``45``;
* middle lines are ranked by a deterministic keyword score (no inference);
* head and tail lines are preserved, while the lowest-scoring middle lines are
  dropped first until both the token/character budget and turn budget fit;
* duplicate lines are dropped and credential-shaped strings are redacted.

The result reports ``turns_observed``, ``token_estimate`` and ``within_budget``
alongside the original metadata fields.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Sequence

__all__ = [
    "CompactConfig",
    "CompactResult",
    "DEFAULT_MAX_TOKENS",
    "compact",
    "estimate_tokens",
]

DEFAULT_MAX_TOKENS = 24_576

_SECRET = re.compile(
    r"(?i)(?:\b(?:hf|sk|ghp|gho|akia|asia)[_-]?[a-z0-9]{16,}\b|"
    r"(?:token|secret|password|api[_-]?key)\s*[:=]\s*\S+)"
)
_TURN_MARKER = re.compile(
    r"(?i)^\s*(?:\[?turn\s*\d*\]?\s*[:>|]?|<\|\s*(?:user|assistant|system)\s*\|>"
    r"|(?:user|assistant|system|tool|human|ai)\s*[>:-])"
)
_OMISSION_MARKER = re.compile(r"^\s*\.\.\. \[\d+ lines omitted\] \.\.\.\s*$")
_DEFAULT_KEYWORDS: tuple[str, ...] = (
    "error", "fail", "exception", "traceback", "denied", "refused", "timeout",
    "warning", "critical", "assert", "mismatch", "found", "result", "status",
    "evidence", "port", "http", "path", "proof", "vulnerable", "fixed", "unproven",
)


def _default_max_tokens() -> int:
    """Read the token budget from the environment, falling back safely."""
    raw = os.environ.get("HARBOR_MAX_SEQ_LEN", "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_TOKENS
    return value if value > 0 else DEFAULT_MAX_TOKENS


@dataclass(frozen=True)
class CompactConfig:
    max_chars: int = 12_000
    head_lines: int = 40
    tail_lines: int = 40
    drop_duplicates: bool = True
    redact: bool = True
    cite_turns: bool = False
    max_tokens: int = field(default_factory=_default_max_tokens)
    max_turns: int = 45
    score_keywords: tuple[str, ...] = field(default_factory=lambda: _DEFAULT_KEYWORDS)

    def validate(self) -> None:
        if self.max_chars <= 0:
            raise ValueError("max_chars must be positive")
        if self.head_lines < 0 or self.tail_lines < 0:
            raise ValueError("line limits must be non-negative")
        if self.max_tokens <= 0 or self.max_turns <= 0:
            raise ValueError("max_tokens and max_turns must be positive")


@dataclass(frozen=True)
class CompactResult:
    text: str
    original_chars: int
    compacted_chars: int
    omitted_lines: int
    duplicate_lines: int
    redactions: int
    sha256: str
    turns_observed: int = 0
    token_estimate: int = 0
    within_budget: bool = True

    def as_dict(self) -> dict[str, object]:
        return {
            "text": self.text,
            "original_chars": self.original_chars,
            "compacted_chars": self.compacted_chars,
            "omitted_lines": self.omitted_lines,
            "duplicate_lines": self.duplicate_lines,
            "redactions": self.redactions,
            "sha256": self.sha256,
            "turns_observed": self.turns_observed,
            "token_estimate": self.token_estimate,
            "within_budget": self.within_budget,
        }


def estimate_tokens(text: str) -> int:
    """Deterministic character-based token estimate (no tokenizer or model)."""
    return (len(text) + 3) // 4 if text else 0


def _dedupe(lines: Sequence[str]) -> tuple[list[str], int]:
    seen: set[str] = set()
    kept: list[str] = []
    duplicates = 0
    for line in lines:
        key = line.strip()
        if key and key in seen:
            duplicates += 1
            continue
        if key:
            seen.add(key)
        kept.append(line)
    return kept, duplicates


def _count_turns(lines: Sequence[str]) -> int:
    """Count explicit turn markers, falling back to non-empty line count."""
    marked = sum(1 for line in lines if _TURN_MARKER.search(line))
    if marked:
        return marked
    return sum(
        1
        for line in lines
        if line.strip() and not _OMISSION_MARKER.match(line)
    )


def _line_score(line: str, keywords: Sequence[str]) -> int:
    """SCoRe-like deterministic evidence score for one line."""
    lowered = line.lower()
    score = 2 * sum(lowered.count(keyword) for keyword in keywords if keyword)
    if re.search(r"\b\d+\b", line):
        score += 1
    if "/" in line:
        score += 1
    return score


def _assemble(
    head: Sequence[str], middle: Sequence[str], tail: Sequence[str], omitted: int
) -> str:
    chunks: list[str] = []
    if head:
        chunks.append("\n".join(head))
    if middle:
        chunks.append("\n".join(middle))
    if omitted:
        chunks.append(f"\n... [{omitted} lines omitted] ...\n")
    if tail:
        chunks.append("\n".join(tail))
    return "\n".join(chunks)


def compact(text: str, *, config: CompactConfig | None = None) -> CompactResult:
    """Compact ``text`` deterministically under the supplied budgets."""
    cfg = config or CompactConfig()
    cfg.validate()
    original = len(text)
    indexed: list[tuple[int, str]] = list(enumerate(text.splitlines()))

    duplicates = 0
    if cfg.drop_duplicates:
        seen: set[str] = set()
        deduped: list[tuple[int, str]] = []
        for idx, line in indexed:
            key = line.strip()
            if key and key in seen:
                duplicates += 1
                continue
            if key:
                seen.add(key)
            deduped.append((idx, line))
        indexed = deduped

    def _fmt(pair: tuple[int, str]) -> str:
        idx, line = pair
        return f"[turn_id={idx}] {line}" if cfg.cite_turns else line

    def _texts(pairs: Sequence[tuple[int, str]]) -> list[str]:
        return [_fmt(p) for p in pairs]

    head_pairs = indexed[: cfg.head_lines]
    if cfg.tail_lines:
        tail_start = max(cfg.head_lines, len(indexed) - cfg.tail_lines)
        tail_pairs = indexed[tail_start:]
    else:
        tail_pairs = []
        tail_start = len(indexed)
    middle_end = tail_start if cfg.tail_lines else len(indexed)
    middle_pairs = indexed[cfg.head_lines : middle_end]
    head = _texts(head_pairs)
    tail = _texts(tail_pairs)
    middle = [line for _idx, line in middle_pairs]

    scores = [_line_score(line, cfg.score_keywords) for line in middle]
    is_turn = [bool(_TURN_MARKER.search(line)) for line in middle]
    marked_mode = any(_TURN_MARKER.search(line) for line in middle + head + tail)
    priority = sorted(range(len(middle)), key=lambda i: (-scores[i], i))

    selected = set(range(len(middle)))

    # Turn budget: discard the lowest-priority turn-bearing middle lines first.
    # Without explicit markers, `_count_turns` falls back to non-empty lines, so
    # any middle line can be dropped to satisfy the same budget.
    reserved_turns = _count_turns(head) + _count_turns(tail)
    current_turns = (
        sum(1 for flag in is_turn if flag) + reserved_turns
        if marked_mode
        else _count_turns([line for _idx, line in indexed])
    )
    excess_turns = current_turns - cfg.max_turns
    if excess_turns > 0:
        for index in reversed(priority):
            if excess_turns <= 0:
                break
            if index in selected and (is_turn[index] or not marked_mode):
                selected.discard(index)
                excess_turns -= 1

    # Token/character budget: drop the lowest-scoring middle lines first.
    def fits(indices: set[int]) -> bool:
        kept_texts = _texts([middle_pairs[i] for i in sorted(indices)])
        output = _assemble(head, kept_texts, tail, len(middle) - len(indices))
        return len(output) <= cfg.max_chars and estimate_tokens(output) <= cfg.max_tokens

    if not fits(selected):
        for index in reversed(priority):
            if index in selected:
                selected.discard(index)
            if fits(selected):
                break

    kept = _texts([middle_pairs[i] for i in sorted(selected)])
    omitted = len(middle) - len(kept)
    output = _assemble(head, kept, tail, omitted)

    redactions = 0
    if cfg.redact:
        output, redactions = _SECRET.subn("[REDACTED]", output)

    if len(output) > cfg.max_chars:
        output = output[: cfg.max_chars] + "\n[TRUNCATED]"

    token_estimate = estimate_tokens(output)
    turns_observed = _count_turns(output.splitlines())
    within_budget = token_estimate <= cfg.max_tokens and turns_observed <= cfg.max_turns
    digest = hashlib.sha256(output.encode("utf-8", errors="replace")).hexdigest()
    return CompactResult(
        text=output,
        original_chars=original,
        compacted_chars=len(output),
        omitted_lines=omitted,
        duplicate_lines=duplicates,
        redactions=redactions,
        sha256=digest,
        turns_observed=turns_observed,
        token_estimate=token_estimate,
        within_budget=within_budget,
    )


def main(argv: list[str] | None = None) -> int:
    import json

    parser = argparse.ArgumentParser(description="Compact text read from stdin.")
    parser.add_argument("--max-chars", type=int, default=12_000)
    parser.add_argument("--max-tokens", type=int, default=None, help="token budget (env HARBOR_MAX_SEQ_LEN)")
    parser.add_argument("--max-turns", type=int, default=45)
    parser.add_argument("--head-lines", type=int, default=40)
    parser.add_argument("--tail-lines", type=int, default=40)
    parser.add_argument(
        "--score-keyword",
        action="append",
        default=None,
        help="extra deterministic score keyword (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="emit result metadata")
    args = parser.parse_args(argv)
    keywords = tuple(args.score_keyword) if args.score_keyword else _DEFAULT_KEYWORDS
    config = CompactConfig(
        max_chars=args.max_chars,
        head_lines=args.head_lines,
        tail_lines=args.tail_lines,
        max_tokens=_default_max_tokens() if args.max_tokens is None else args.max_tokens,
        max_turns=args.max_turns,
        score_keywords=keywords,
    )
    result = compact(sys.stdin.read(), config=config)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(result.text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
