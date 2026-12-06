#!/bin/sh
set -eu

mkdir -p /logs/verifier

if python3 /tests/oracle_answer.py \
        --workspace /workspace \
        --expected /tests/expected.json \
        --json > /logs/verifier/result.json 2>&1; then
    printf '1\n' > /logs/verifier/reward.txt
else
    printf '0\n' > /logs/verifier/reward.txt
fi
