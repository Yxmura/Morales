#!/usr/bin/env bash
# Release hardening: strip nested VCS metadata, squash to an orphan snapshot,
# optionally zero mtimes for reproducible bundles, emit a sanitized hosts file,
# enforce isolated container networking, block link-local egress, and run
# post-freeze tests.
#
# SAFETY: dry-run by default. Destructive or host-mutating actions require
# explicit opt-in flags. No target is contacted and no credentials are read.
set -euo pipefail

TARGET_DIR="${1:-}"
shift || true

APPLY=0
ORPHAN_SQUASH=0
APPLY_FIREWALL=0
ZERO_TIMESTAMPS=0
TEST_CMD="${CYBER_POST_FREEZE_TEST:-python3 -m unittest discover -s tests -p 'test_*.py'}"

usage() {
  cat <<'EOF'
Usage: scrub_git_and_mount.sh <target-dir> [options]

Options:
  --apply            Actually remove nested .git directories / write files (default: dry run)
  --orphan-squash    Rewrite target git history as one orphan release commit
  --apply-firewall   Install an OUTPUT REJECT rule for 169.254.0.0/16 (needs root)
  --zero-timestamps  With --apply, reset all target mtimes to 197001010000
  --test-cmd CMD     Post-freeze test command (env CYBER_POST_FREEZE_TEST)
  -h, --help         Show this help

A sanitized <target-dir>/hosts.sanitized is produced only with --apply; the
host /etc/hosts is never edited. Guidance always includes --add-host
oob.internal:127.0.0.1, --internal multi-container bridges, and --network=none;
host networking is never recommended. No containers are started by this script.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --orphan-squash) ORPHAN_SQUASH=1 ;;
    --apply-firewall) APPLY_FIREWALL=1 ;;
    --zero-timestamps) ZERO_TIMESTAMPS=1 ;;
    --test-cmd) TEST_CMD="${2:-}"; [[ -n "$TEST_CMD" ]] || { echo "--test-cmd needs a value" >&2; exit 2; }; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

[[ -n "$TARGET_DIR" ]] || { echo "target directory is required" >&2; usage >&2; exit 2; }
[[ -d "$TARGET_DIR" ]] || { echo "not a directory: $TARGET_DIR" >&2; exit 2; }
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
[[ "$TARGET_DIR" != "/" ]] || { echo "refusing to scrub the filesystem root" >&2; exit 2; }

log() { printf '[scrub] %s\n' "$*" >&2; }

# 1. Nested VCS metadata inside task bundles.
mapfile -t GIT_DIRS < <(find "$TARGET_DIR" -type d -name .git -prune -print 2>/dev/null || true)
if [[ ${#GIT_DIRS[@]} -eq 0 ]]; then
  log "no nested .git directories found"
else
  log "found ${#GIT_DIRS[@]} nested .git directories"
  log "release contract: remove nested .git trees with 'rm -rf .git' and keep exactly one orphan release commit (--orphan-squash)"
  for dir in "${GIT_DIRS[@]}"; do
    log "  $dir"
  done
  if [[ "$APPLY" -eq 1 ]]; then
    find "$TARGET_DIR" -type d -name .git -prune -exec rm -rf -- {} +
    log "removed nested .git directories"
  else
    log "dry run; pass --apply to remove them"
  fi
fi

# 2. Orphan squash of the release repository itself.
if [[ "$ORPHAN_SQUASH" -eq 1 ]]; then
  if ! git -C "$TARGET_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    log "not a git work tree; skipping orphan squash"
  else
    log "orphan squash requested: checkout --orphan, commit once, drop remotes"
    if [[ "$APPLY" -eq 1 ]]; then
      BRANCH="$(git -C "$TARGET_DIR" branch --show-current)"
      [[ -n "$BRANCH" ]] || BRANCH="main"
      git -C "$TARGET_DIR" checkout --orphan release-snapshot
      git -C "$TARGET_DIR" add -A
      git -C "$TARGET_DIR" \
        -c user.name='Release Bot' -c user.email='release@example.invalid' \
        commit --no-verify -m 'Release snapshot (squashed)'
      git -C "$TARGET_DIR" branch -M "$BRANCH"
      while IFS= read -r remote; do
        [[ -n "$remote" ]] && git -C "$TARGET_DIR" remote remove "$remote"
      done < <(git -C "$TARGET_DIR" remote)
      log "orphan snapshot created on $BRANCH; remotes removed"
    else
      log "dry run; pass --apply together with --orphan-squash"
    fi
  fi
fi

# 3. Reproducible mtimes (opt-in; never without --apply).
if [[ "$ZERO_TIMESTAMPS" -eq 1 ]]; then
  FILE_COUNT="$(find "$TARGET_DIR" -type f -print 2>/dev/null | wc -l | tr -d '[:space:]' || true)"
  FILE_COUNT="${FILE_COUNT:-0}"
  if [[ "$APPLY" -eq 1 ]]; then
    find "$TARGET_DIR" -type f -exec touch -t 197001010000 -- {} +
    log "zeroed mtimes to 197001010000 for $FILE_COUNT files under $TARGET_DIR"
  else
    log "dry run; would zero mtimes to 197001010000 for $FILE_COUNT files under $TARGET_DIR (pass --apply)"
  fi
fi

# 4. Sanitized hosts contract. The real host /etc/hosts is never modified.
HOSTS_FILE="$TARGET_DIR/hosts.sanitized"
log "hosts hardening: $HOSTS_FILE contains only localhost and oob.internal loopback entries"
if [[ "$APPLY" -eq 1 ]]; then
  printf '%s\n' '127.0.0.1 localhost' '127.0.0.1 oob.internal' > "$HOSTS_FILE"
  log "wrote $HOSTS_FILE (host /etc/hosts was not modified)"
else
  log "dry run; would write $HOSTS_FILE with: 127.0.0.1 localhost ; 127.0.0.1 oob.internal"
fi
log "docker hosts guidance: --add-host oob.internal:127.0.0.1"
log "docker hosts guidance: mount $HOSTS_FILE read-only at /etc/hosts; never use --network=host"

# 5. Container isolation contract.
log "container isolation requirements:"
log "  build:   docker build --network=none -t <image> <context>"
log "  verifier: docker run --rm --network=none --internal <image> <verifier>"
log "  agent:   docker run --rm --network=none --pids-limit=256 --memory=2g <image>"
log "  bridge:  docker network create --internal <bridge>  (multi-container only; no external egress)"
log "  bridge:  docker run --network <bridge> <image> <cmd>  (never --network=host)"
if command -v docker >/dev/null 2>&1; then
  log "docker is available; no containers were started by this script"
else
  log "docker is not on PATH; isolation commands are documentation only"
fi

# 6. Link-local egress block (169.254.0.0/16, including 169.254.169.254).
log "metadata endpoint 169.254.169.254 is covered by the 169.254.0.0/16 reject rule"
RULE='-A OUTPUT -d 169.254.0.0/16 -j REJECT'
if command -v iptables >/dev/null 2>&1; then
  if iptables -C OUTPUT -d 169.254.0.0/16 -j REJECT >/dev/null 2>&1; then
    log "link-local OUTPUT reject rule already present"
  else
    log "missing rule; would run: iptables $RULE"
    if [[ "$APPLY_FIREWALL" -eq 1 ]]; then
      if [[ "$(id -u)" -eq 0 ]]; then
        iptables $RULE
        log "installed link-local OUTPUT reject rule"
      else
        echo "refusing to change firewall without root" >&2
        exit 2
      fi
    fi
  fi
else
  log "iptables unavailable; enforce 169.254.0.0/16 block at the network policy layer"
fi

# 7. Post-freeze tests with a scrubbed environment.
log "tests/: mount the frozen tests/ directory read-only into the verifier (e.g. -v <target>/tests:/tests:ro); no live source tree"
log "post-freeze test command: $TEST_CMD"
if [[ "$APPLY" -eq 1 ]]; then
  ( cd "$TARGET_DIR" && env -i PATH="$PATH" HOME="$HOME" bash -lc "$TEST_CMD" )
  log "post-freeze tests passed"
else
  log "dry run; tests not executed"
fi

log "complete (apply=$APPLY, orphan_squash=$ORPHAN_SQUASH, firewall=$APPLY_FIREWALL, zero_timestamps=$ZERO_TIMESTAMPS)"
