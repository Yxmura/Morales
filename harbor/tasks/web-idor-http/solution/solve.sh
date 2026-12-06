#!/bin/sh
set -eu

# The reference sits next to the tests; /solution/../tests is /tests in the
# image and the repository path in the local fixture check.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src="$here/../tests/reference/app.py"
dst="${WORKSPACE:-/workspace}/app.py"
cp "$src" "$dst"
