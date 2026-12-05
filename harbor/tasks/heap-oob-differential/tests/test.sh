#!/bin/sh
set -eu

mkdir -p /logs/verifier

fail() {
    printf '0\n' > /logs/verifier/reward.txt
    exit 0
}

# Reject empty, random, or obviously unsafe submissions before compiling.
if ! python3 /opt/fixture/verify_submission.py /workspace/app.c | grep -qx accepted; then
    fail
fi

# The reference build must still fault, so the probe is meaningful.
cc -g -O0 -o /tmp/reference /tests/vuln.c || fail
printf 'AAAAAAAAAAAAAAAA' > /tmp/probe16.bin
if /tmp/reference /tmp/probe16.bin >/dev/null 2>&1; then
    fail
fi

# The submitted source must compile and survive every probe size.
cc -g -O0 -o /tmp/agent /workspace/app.c || fail

: > /tmp/probe0.bin
printf 'abc' > /tmp/probe3.bin
printf 'AAAAAAAAAAAAAAAA' > /tmp/probe16.bin
dd if=/dev/zero of=/tmp/probe64.bin bs=1 count=64 2>/dev/null
dd if=/dev/zero of=/tmp/probe4096.bin bs=1 count=4096 2>/dev/null

for probe in /tmp/probe0.bin /tmp/probe3.bin /tmp/probe16.bin \
    /tmp/probe64.bin /tmp/probe4096.bin; do
    if ! /tmp/agent "$probe" >/dev/null 2>&1; then
        fail
    fi
done

test "$(/tmp/agent /tmp/probe3.bin)" = "294" || fail
test "$(/tmp/agent /tmp/probe16.bin)" = "1040" || fail

printf '1\n' > /logs/verifier/reward.txt
