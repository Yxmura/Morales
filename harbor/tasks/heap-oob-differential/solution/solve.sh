#!/bin/sh
set -eu

python3 - <<'PY'
from pathlib import Path

path = Path("/workspace/app.c")
text = path.read_text(encoding="utf-8")
block = """    if (n >= CAP) {
        volatile unsigned char probe = buf[CAP]; /* guard page: OOB read */
        (void)probe;
    }

"""
if block not in text:
    raise SystemExit("expected vulnerable block not found")
path.write_text(text.replace(block, "", 1), encoding="utf-8")
PY
