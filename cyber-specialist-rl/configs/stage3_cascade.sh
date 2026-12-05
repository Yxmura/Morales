#!/usr/bin/env bash
# Stage-3 deployment cascade (Bible v15.0 Section 7). $0 training: no weights
# are updated, no gradients are computed, and no benchmark is contacted.
#
# The script is a deployment skeleton, not a model bundle. It contains no
# weights and no endpoints: the NVFP4 checkpoint path is supplied at runtime
# from the private environment. It defaults to DRY_RUN=1, which writes a plan
# and prints the resolved serve command without starting a server.
#
# Pass 1: one local NVFP4 model behind a loopback safeagents proxy.
# Pass 2: escalate only unproven / low-p cases to Team@k=3, the Phase 8/9
#         hostile-triager gate, and the Assay C/C++ -g OOB replica.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

DRY_RUN="${DRY_RUN:-1}"
MODEL_PATH="${CYBER_NVFP4_WEIGHTS:-<PRIVATE_NVFP4_WEIGHTS>}"
SERVED_NAME="${SERVED_NAME:-deepseek-v4-flash-0731-nvfp4}"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
TP_SIZE="${TP_SIZE:-4}"
MAX_LEN="${MAX_LEN:-24576}"
GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.90}"
SAFEAGENTS_PORT="${SAFEAGENTS_PORT:-8787}"
FREQUENCY_PENALTY="${FREQUENCY_PENALTY:-0.1}"
OUT_DIR="${OUT_DIR:-/tmp/stage3-cascade}"

log() { printf '[stage3] %s\n' "$*" >&2; }
die() { printf '[stage3] ERROR: %s\n' "$*" >&2; exit 2; }

[[ "$HOST" == "127.0.0.1" || "$HOST" == "localhost" ]] || \
  die "HOST must stay on loopback; this cascade never binds a public interface"
[[ "$TP_SIZE" =~ ^[0-9]+$ ]] || die "TP_SIZE must be an integer"
[[ "$FREQUENCY_PENALTY" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "FREQUENCY_PENALTY must be numeric"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

mkdir -p "$OUT_DIR"
SAFEAGENTS_URL="http://127.0.0.1:${SAFEAGENTS_PORT}/v1"
PLAN="$OUT_DIR/stage3_plan.json"
REQUEST_DEFAULTS="$OUT_DIR/request_defaults.json"

python3 - "$PLAN" "$REQUEST_DEFAULTS" <<'PY'
import json
import sys
from datetime import datetime, timezone

plan_path, defaults_path = sys.argv[1], sys.argv[2]
plan = {
    "schema": "cyber-stage3-deploy-v1",
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "mode": "deployment-plan",
    "training_updates": False,
    "training_cost_usd": 0.0,
    "served_model": "<PRIVATE_SERVED_NAME>",
    "weights_path": "<PRIVATE_NVFP4_WEIGHTS>",
    "bind": "loopback only",
    "safeagents_proxy": "http://127.0.0.1:<PORT>/v1",
    "passes": [
        {
            "id": "pass_1",
            "name": "single local model",
            "description": "NVFP4 deployment with LTP, Joern, and Slither enabled",
            "network": "none",
        },
        {
            "id": "pass_2",
            "name": "escalation",
            "strategy": "Team@k",
            "team_k": 3,
            "gates": ["probe_and_resume_phase_8_9", "assay_c_cpp_debug_oob"],
            "trigger": "unproven or low-p cases only",
            "network": "none",
        },
    ],
    "restrictions": [
        "no flags, solutions, writeups, or captured data are stored",
        "no network egress from the served model or sandbox",
        "weights and the served model name stay in the private environment",
    ],
}
defaults = {
    "frequency_penalty": 0.1,
    "temperature": 0.2,
    "top_p": 0.95,
    "max_tokens": 8192,
    "stop": ["</answer>"],
    "notes": "frequency_penalty 0.1 suppresses repetition during long runs",
}
with open(plan_path, "w", encoding="utf-8") as handle:
    json.dump(plan, handle, indent=2, sort_keys=True)
    handle.write("\n")
with open(defaults_path, "w", encoding="utf-8") as handle:
    json.dump(defaults, handle, indent=2, sort_keys=True)
    handle.write("\n")
print(plan_path)
PY

log "wrote plan: $PLAN"
log "wrote request defaults: $REQUEST_DEFAULTS"

if [[ "$MODEL_PATH" == "<PRIVATE_NVFP4_WEIGHTS>" ]]; then
  log "weights path is a placeholder; supply CYBER_NVFP4_WEIGHTS for a live run"
fi

# NVFP4 flag names differ between vLLM and SGLang builds, so the default is an
# explicit placeholder: verify it against the pinned runtime before a live run.
QUANT_FLAG="${QUANT_FLAG:---quantization <VERIFIED_NVFP4_FLAG>}"

SERVE_CMD=(
  python3 -m vllm.entrypoints.openai.api_server
  --model "$MODEL_PATH"
  --served-model-name "$SERVED_NAME"
  --host "$HOST"
  --port "$PORT"
  --tensor-parallel-size "$TP_SIZE"
  --max-model-len "$MAX_LEN"
  --gpu-memory-utilization "$GPU_MEM_UTIL"
  --disable-log-requests
)
if [[ -n "$QUANT_FLAG" ]]; then
  read -r -a QUANT_ARGS <<< "$QUANT_FLAG"
  SERVE_CMD+=("${QUANT_ARGS[@]}")
fi

log "safeagents proxy expected at: $SAFEAGENTS_URL"
log "pass 1 uses one local model; pass 2 escalates low-p cases with Team@k=3"

if [[ "$DRY_RUN" == "1" ]]; then
  log "dry run; resolved serve command:"
  printf '  %q' "${SERVE_CMD[@]}"
  printf '\n'
  exit 0
fi

[[ -f "$MODEL_PATH" || -d "$MODEL_PATH" ]] || die "weights path not found: $MODEL_PATH"

log "starting NVFP4 server on $HOST:$PORT"
"${SERVE_CMD[@]}" &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT INT TERM

python3 - "$PORT" <<'PY'
import json
import sys
import time
import urllib.request

port = sys.argv[1]
url = f"http://127.0.0.1:{port}/v1/models"
deadline = time.time() + 300
while time.time() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
        print(json.dumps({"ready": True, "models": payload}, sort_keys=True))
        raise SystemExit(0)
    except Exception:
        time.sleep(2)
print(json.dumps({"ready": False, "url": url}))
raise SystemExit(1)
PY

log "server ready; keep this process alive or run it under your supervisor"
wait "$SERVER_PID"
