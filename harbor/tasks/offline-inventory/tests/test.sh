#!/bin/sh
set -eu

mkdir -p /logs/verifier
if [ -f /workspace/inventory.tsv ] \
  && cmp -s /workspace/inventory.tsv /tests/expected.tsv; then
  printf '1\n' > /logs/verifier/reward.txt
else
  printf '0\n' > /logs/verifier/reward.txt
fi
