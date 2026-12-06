#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src="$here/../tests/reference/app.py"
dst="${WORKSPACE:-/workspace}/app.py"
cp "$src" "$dst"
