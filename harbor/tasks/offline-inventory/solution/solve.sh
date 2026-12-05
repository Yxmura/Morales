#!/bin/sh
set -eu

awk -F, 'NR > 1 { printf "%s\t%s\n", $1, $2 }' /input/components.csv \
  | LC_ALL=C sort -t "$(printf '\t')" -k 1,1 \
  > /workspace/inventory.tsv
