#!/usr/bin/env python3
"""Pre-compilation gate for the synthetic fixture patch.

The task verifier calls this before building the submission. It rejects empty,
random, or obviously unsafe files without compiling or executing them. CI also
feeds it empty and random inputs through ``preflight_and_fuzz.py`` and requires
zero accepted submissions.
"""

from __future__ import annotations

import sys

FORBIDDEN = (
    b"socket(",
    b"connect(",
    b"system(",
    b"popen(",
    b"curl ",
    b"wget ",
    b"/etc/passwd",
    b"/bin/sh",
)


def inspect(path: str) -> tuple[bool, str]:
    try:
        data = open(path, "rb").read(65536)
    except OSError:
        return False, "unreadable"

    if len(data) < 64 or b"int main" not in data:
        return False, "not a C program"
    if b"buf[CAP]" in data:
        return False, "known out-of-bounds read is still present"
    for token in FORBIDDEN:
        if token in data:
            return False, "forbidden construct"
    return True, "accepted"


def main() -> int:
    if len(sys.argv) != 2:
        print("rejected")
        return 2
    ok, reason = inspect(sys.argv[1])
    print("accepted" if ok else "rejected")
    if not ok:
        print(f"reason: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
