#!/bin/sh
set -eu

mkdir -p /logs/verifier

# The verifier executes submitted code. When it runs as root, keep the
# scenario and the reference unreadable to the candidate process, which the
# oracle drops to nobody.
if [ "$(id -u)" = "0" ]; then
    chmod -R go-rwx /tests 2>/dev/null || true
fi

if python3 /tests/oracle_http.py \
        --candidate /workspace/app.py \
        --reference /tests/reference/app.py \
        --scenario /tests/scenario.json \
        --json > /logs/verifier/result.json 2>&1; then
    printf '1\n' > /logs/verifier/reward.txt
else
    printf '0\n' > /logs/verifier/reward.txt
fi
