#!/bin/sh
set -eu

src="${FIXTURE_DIR:-/opt/fixture}/app_fixed.py"
dst="${WORKSPACE:-/workspace}/app.py"
cp "$src" "$dst"
