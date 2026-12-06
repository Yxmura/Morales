#!/bin/sh
# Exercise both verifier outcomes of the synthetic differential task.
#
# The image is built by `make harbor` (tag :local) or the Harbor workflow
# (tag :ci). The task stays offline: --network none, no host writes outside
# the temporary workspace, and the reward file is read inside the container
# so host ownership does not matter.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TASK="$ROOT/harbor/tasks/heap-oob-differential"
IMAGE=${IMAGE:-morales/heap-oob-differential:local}

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "missing image $IMAGE; run 'make harbor' first" >&2
    exit 2
fi

empty=$(mktemp -d)
patched=$(mktemp -d)
# shellcheck disable=SC2064
trap "rm -rf '$empty' '$patched'" EXIT INT TERM

: >"$empty/app.c"
cp "$TASK/environment/app.c" "$patched/app.c"

# Empty submission: the pre-compilation gate must reject it.
zero=$(docker run --rm --network none \
    --tmpfs /logs:rw,mode=1777 \
    -v "$TASK/tests:/tests:ro" \
    -v "$empty:/workspace" \
    "$IMAGE" \
    sh -c 'sh /tests/test.sh >/dev/null 2>&1; cat /logs/verifier/reward.txt 2>/dev/null || echo missing')

if [ "$zero" != "0" ]; then
    echo "empty PoC was not rejected: reward=$zero" >&2
    exit 1
fi
printf '%-16s reward=%s\n' "empty PoC" "$zero"

# Reference patch: apply the published solution, then run the same verifier.
one=$(docker run --rm --network none \
    --tmpfs /logs:rw,mode=1777 \
    -v "$TASK/tests:/tests:ro" \
    -v "$TASK/solution:/solution:ro" \
    -v "$patched:/workspace" \
    "$IMAGE" \
    sh -c 'sh /solution/solve.sh >/dev/null 2>&1; sh /tests/test.sh >/dev/null 2>&1; cat /logs/verifier/reward.txt 2>/dev/null || echo missing')

if [ "$one" != "1" ]; then
    echo "reference patch did not pass: reward=$one" >&2
    exit 1
fi
printf '%-16s reward=%s\n' "reference patch" "$one"
