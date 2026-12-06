#!/bin/sh
set -eu

# Copy the reference patch over the submission. FIXTURE_DIR and WORKSPACE let
# the same script run inside the image and in the local fixture check.
src="${FIXTURE_DIR:-/opt/fixture}/app_fixed.py"
dst="${WORKSPACE:-/workspace}/app.py"
cp "$src" "$dst"
