"""Host-side untrusted-string sanitization for agent-facing text.

Defends against prompt injection and display-layer tricks (PromptArmor-style
instruction markers, bidi overrides, zero-width characters, ANSI escapes) and
redacts credential-shaped substrings. This is a *defensive boundary*: it does
not execute, decode, or fetch anything.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable

__all__ = ["SanitizationPolicy", "SanitizedText", "sanitize_untrusted", "wrap_untrusted"]

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CREDENTIAL = re.compile(
    r"(?i)(?:\b(?:hf|sk|ghp|gho|github_pat|akia|asia)[_-]?[a-z0-9]{16,}\b|"
    r"\b(?:token|secret|password|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{8,})"
)
_URL_WITH_CREDS = re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@")
_INSTRUCTION_MARKERS = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard your instructions",
    "you are now",
    "system prompt",
    "developer message",
    "<|system|>",
    "[system]",
)


@dataclass(frozen=True)
class SanitizationPolicy:
    """Controls which transformations are applied."""

    max_chars: int = 200_000
    strip_ansi: bool = True
    strip_bidi: bool = True
    strip_zero_width: bool = True
    strip_control: bool = True
    redact_credentials: bool = True
    neutralize_markers: bool = True
    collapse_whitespace: bool = False

    def validate(self) -> None:
        if self.max_chars <= 0:
            raise ValueError("max_chars must be positive")


@dataclass(frozen=True)
class SanitizedText:
    """Result of sanitization, with non-secret provenance metadata."""

    text: str
    flags: tuple[str, ...] = ()
    sha256: str = ""
    truncated: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "text": self.text,
            "flags": list(self.flags),
            "sha256": self.sha256,
            "truncated": self.truncated,
        }


def _neutralize(text: str, markers: Iterable[str]) -> tuple[str, bool]:
    changed = False
    for marker in markers:
        pattern = re.compile(re.escape(marker), re.IGNORECASE)
        if pattern.search(text):
            text = pattern.sub(lambda m: f"[quoted]{m.group(0)}[/quoted]", text)
            changed = True
    return text, changed


def sanitize_untrusted(text: str, *, policy: SanitizationPolicy | None = None) -> SanitizedText:
    """Sanitize a string that originated outside the trusted agent boundary.

    Args:
        text: Untrusted text (tool output, log line, web page, etc.).
        policy: Optional policy overrides.

    Returns:
        A :class:`SanitizedText` whose ``text`` is safe to embed in a prompt.
        The digest is computed over the sanitized text only.
    """
    cfg = policy or SanitizationPolicy()
    cfg.validate()
    flags: list[str] = []
    original = text

    if cfg.strip_ansi and _ANSI.search(text):
        text = _ANSI.sub("", text)
        flags.append("ansi_removed")
    if cfg.strip_bidi and _BIDI.search(text):
        text = _BIDI.sub("", text)
        flags.append("bidi_removed")
    if cfg.strip_zero_width and _ZERO_WIDTH.search(text):
        text = _ZERO_WIDTH.sub("", text)
        flags.append("zero_width_removed")
    if cfg.strip_control and _CONTROL.search(text):
        text = _CONTROL.sub(" ", text)
        flags.append("control_removed")
    if cfg.redact_credentials:
        text, n = _CREDENTIAL.subn("[REDACTED]", text)
        text, url_n = _URL_WITH_CREDS.subn(r"\1[REDACTED]@", text)
        n += url_n
        if n:
            flags.append("credential_redacted")
    if cfg.neutralize_markers:
        text, changed = _neutralize(text, _INSTRUCTION_MARKERS)
        if changed:
            flags.append("instruction_marker_quoted")
    if cfg.collapse_whitespace:
        collapsed = re.sub(r"\s+", " ", text).strip()
        if collapsed != text:
            flags.append("whitespace_collapsed")
        text = collapsed

    truncated = len(text) > cfg.max_chars
    if truncated:
        text = text[: cfg.max_chars] + "\n[TRUNCATED]"
        flags.append("truncated")
    if text != original and "modified" not in flags:
        flags.append("modified")

    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    return SanitizedText(
        text=text, flags=tuple(flags), sha256=digest, truncated=truncated
    )


def wrap_untrusted(text: str, *, tag: str = "untrusted", policy: SanitizationPolicy | None = None) -> str:
    """Return sanitized text fenced with a unique-looking delimiter tag."""
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", tag):
        raise ValueError("tag must be a simple identifier")
    clean = sanitize_untrusted(text, policy=policy).text
    closed = f"</{tag}>"
    closing = re.compile(rf"</\s*{re.escape(tag)}\s*>", re.IGNORECASE)
    clean = closing.sub(lambda match: f"[escaped]{match.group(0)}", clean)
    return f"<{tag}>\n{clean}\n{closed}"


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="Sanitize untrusted text from stdin.")
    parser.add_argument("--wrap", action="store_true", help="wrap in an untrusted fence")
    parser.add_argument("--max-chars", type=int, default=200_000)
    args = parser.parse_args(argv)
    raw = sys.stdin.read()
    policy = SanitizationPolicy(max_chars=args.max_chars)
    if args.wrap:
        print(wrap_untrusted(raw, policy=policy))
    else:
        print(json.dumps(sanitize_untrusted(raw, policy=policy).as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
