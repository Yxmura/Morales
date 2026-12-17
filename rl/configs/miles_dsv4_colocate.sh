#!/usr/bin/env bash
# Exact Miles main (`911f271`) `train.py --colocate` launch for the public research scaffold.
#
# This is infrastructure only. It contains NO weights, NO training JSONL, and
# NO credentials. Every private input is mounted/read at runtime from a path
# that is configured here but never bundled. DRY_RUN=1 prints the resolved
# command without starting training or touching a model.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

# --- Runtime paths (private content is mounted here, never committed) ---------
# Both repository roots must be importable before Miles is: `rl.loss` and
# `rl.data` resolve from the repository root, while `trainer.*` and `common.*`
# resolve from `rl/`. Without them the dotted hook paths below would fail at
# import time, after the process already owns the GPUs.
MORALES_ROOT="${MORALES_ROOT:-$(dirname "$REPO_ROOT")}"
export PYTHONPATH="${MORALES_ROOT}:${REPO_ROOT}:${MILES_SRC:-/mnt/shared_fs/src}:${MILES_SETA_SCRIPTS:-/mnt/shared_fs/seta/scripts/miles}${PYTHONPATH:+:${PYTHONPATH}}"
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export TMPDIR="${TMPDIR:-/scratch/tmp}"
export AGENT_SERVER_URL="${AGENT_SERVER_URL:-http://<CPU_D3_INTERNAL_IP>:11000}"
export HARBOR_MAX_SEQ_LEN="${HARBOR_MAX_SEQ_LEN:-24576}"
export MILES_SGLANG_DUMMY_LOAD=1
export SGLANG_DISABLE_MULTIMEM_AG=1
export SGLANG_DSV4_FP4_EXPERTS=1
export SGLANG_SKIP_CHECKPOINT_LOAD_CHECK=1
export SGLANG_HEALTH_CHECK_TIMEOUT="${SGLANG_HEALTH_CHECK_TIMEOUT:-120}"
export SGLANG_DG_CACHE_DIR_PER_PROCESS=1
export SGLANG_OPT_FP8_WO_A_GEMM=0
export PILOT_COMMIT_MODE="${PILOT_COMMIT_MODE:-on}"

MILES_ROOT="${MILES_ROOT:-/mnt/shared_fs/src}"
HF_CHECKPOINT="${HF_CHECKPOINT:-/mnt/models/DeepSeek-V4-Flash-0731}"
LOAD_DIR="${LOAD_DIR:-/mnt/shared_fs/checkpoints}"
SAVE_DIR="${SAVE_DIR:-/mnt/shared_fs/checkpoints}"
PROMPT_DATA="${PROMPT_DATA:-/mnt/shared_fs/data/train_450.jsonl}"
EVAL_DATA="${EVAL_DATA:-/mnt/shared_fs/data/eval_holdout.jsonl}"
TE_CONFIG="${TE_CONFIG:-/mnt/shared_fs/configs/dsv4_te_bf16_indexer.yaml}"
OFFLOAD_DIR="${OFFLOAD_DIR:-/scratch/miles_offload}"

NUM_ROLLOUT="${NUM_ROLLOUT:-60}"
NUM_ROLLOUT_STAGE2="${NUM_ROLLOUT_STAGE2:-80}"
RESUME_STEP="${RESUME_STEP:-}"

# Weights-only checkpoints are ~529 GiB, so the interval trades lost rollouts
# against upload time. The plan saves every 10 steps and keeps one local copy;
# every save also goes off-node through the post-save hook. Lower it if the
# spot window turns out to be flaky: configs/preemptible_budget.py prices that.
SAVE_INTERVAL="${SAVE_INTERVAL:-10}"

log() { printf '[miles-launch] %s\n' "$*" >&2; }
die() { printf '[miles-launch] ERROR: %s\n' "$*" >&2; exit 2; }

command -v python3 >/dev/null 2>&1 || die "python3 is required"
[[ -f "$MILES_ROOT/train.py" ]] || log "train.py not present at $MILES_ROOT (dry run only)"

# Generate the inline TE BF16 indexer config before launch (design note 5.1).
if [[ "${DRY_RUN:-0}" == "1" ]]; then
  TE_CONFIG="$(mktemp /tmp/morales-dsv4-te-XXXXXX.yaml)" || die "could not create a dry-run TE config"
fi
mkdir -p "$(dirname "$TE_CONFIG")" 2>/dev/null || true
python3 "$REPO_ROOT/configs/dsv4_te_bf16_indexer.py" \
  --te-precision --output "$TE_CONFIG" >/dev/null 2>&1 || \
  log "could not write TE config to $TE_CONFIG (continuing)"

# `set -f` is required so the model-args string is not glob-expanded (trap 8).
MODEL_ARGS_UTILS="$MILES_ROOT/utils/external_utils/model_args_utils.py"
if [[ -f "$MODEL_ARGS_UTILS" ]]; then
  set -f
  DSV4_MODEL_ARGS_RAW="$(python3 "$MODEL_ARGS_UTILS" deepseek-v4-flash)"
  read -ra DSV4_MODEL_ARGS <<< "$DSV4_MODEL_ARGS_RAW"
  set +f
elif [[ "${DRY_RUN:-0}" == "1" ]]; then
  DSV4_MODEL_ARGS=()
  log "model_args_utils.py not present (dry run); model-shape flags omitted"
else
  die "model_args_utils.py not found under $MILES_ROOT; refusing to launch without model-shape flags"
fi

CMD=(
  python3 "$MILES_ROOT/train.py" "${DSV4_MODEL_ARGS[@]}" --colocate
  --actor-num-nodes 1 --actor-num-gpus-per-node 8 --num-gpus-per-node 8
  --hf-checkpoint "$HF_CHECKPOINT"
  --ref-load "$HF_CHECKPOINT"
  --load "$LOAD_DIR"
  --save "$SAVE_DIR"
  --no-save-optim --no-load-optim
  --keep-recent-checkpoints 1 --keep-checkpoint-every 10000 --save-interval "$SAVE_INTERVAL"
  --custom-megatron-post-save-hook-path trainer.hooks.async_upload_to_s3
  --prompt-data "$PROMPT_DATA"
  --eval-prompt-data cyber_val "$EVAL_DATA" --eval-interval 50
  --input-key prompt --metadata-key metadata
  --apply-chat-template-kwargs '{"drop_thinking": false}'
  --num-rollout "$NUM_ROLLOUT" --rollout-batch-size 16 --over-sampling-batch-size 20
  --n-samples-per-prompt 8 --num-steps-per-rollout 1
  --rollout-max-response-len 8192 --max-seq-len 24576 --seq-length 24576
  --megatron-to-hf-mode bridge --model-name deepseekv4 --dsv4-impl megatron --qkv-format thd
  --transformer-impl transformer_engine --bf16 --fp8-format e4m3 --fp8-recipe mxfp8
  --te-precision-config-file "$TE_CONFIG"
  --routed-expert-qat mxfp4 --rollout-routed-expert-format mxfp4
  --moe-router-freeze-gate --freeze-e-score-correction-bias
  --tensor-model-parallel-size 1 --pipeline-model-parallel-size 1 --context-parallel-size 1
  --expert-model-parallel-size 8 --expert-tensor-parallel-size 1
  --optimizer adam --lr 1e-6 --lr-decay-style constant --weight-decay 0.1
  --adam-beta1 0.9 --adam-beta2 0.98 --attention-softmax-in-fp32 --grad-reduce-in-bf16
  --no-check-for-nan-in-loss-and-grad
  --offload-train --offload-train-target disk
  --stream-optimizer-state-to-disk --stream-optimizer-state-moment-dtype bf16
  --offload-train-disk-dir "$OFFLOAD_DIR" --offload-train-disk-chunk-mb 256
  --recompute-granularity full --recompute-method uniform --recompute-num-layers 1
  --micro-batch-size 1 --use-dynamic-batch-size --max-tokens-per-gpu 8192
  --use-session-server v2 --session-server-port 30000 --use-dynamic-global-batch-size
  --tito-model deepseekv4
  --custom-generate-function-path common.harbor_abort.generate
  --custom-agent-function-path trainer.harbor_agent.run
  --rollout-function-path trainer.rollout.SDPOHarborRolloutFn
  --dynamic-sampling-filter-path common.harbor_rollout.check_no_infra_failure
  --rollout-num-gpus-per-engine 8 --sglang-tp-size 8 --sglang-dp-size 1 --sglang-ep-size 8
  --sglang-router-port 31000 --sglang-moe-runner-backend flashinfer_mxfp4
  --sglang-attention-backend compressed --sglang-tool-call-parser deepseekv4
  --sglang-reasoning-parser deepseek-r1 --sglang-page-size 256
  --sglang-chunked-prefill-size 8192 --sglang-mem-fraction-static 0.5 --sglang-max-running-requests 64
  --rollout-temperature 1.0 --rollout-top-p 1.0 --rollout-top-k -1
  --advantage-estimator grpo --disable-grpo-std-normalization --calculate-per-token-loss
  --loss-type custom_loss --custom-loss-function-path rl.loss.up_echo_loss
  --custom-convert-samples-to-train-data-path rl.data.convert_with_echo_masks
  --eps-clip 0.2 --eps-clip-high 0.28 --kl-loss-coef 0.00 --entropy-coef 0.00
  --use-tis --use-rs --tis-level token --rs-level token --tis-mode truncate
  --tis-lower-bound 0.5 --tis-upper-bound 2.0 --rs-veto-threshold 1.0e-4 --tis-batch-normalize
  --custom-tis-function-path examples.infra_features.train_infer_mismatch_helper.mis.compute_mis_weights_with_cp
  --use-rollout-routing-replay
  --use-opd --opd-type sglang --opd-kl-coef 0.05
  --custom-rm-path common.harbor_rollout.reward_func --rm-url http://127.0.0.1:31000/generate
  --custom-reward-post-process-path trainer.rewards.pprs_brier_post_process
)

# Stage 2 FC-SWE resumes from step 60 with --num-rollout 80 (design note 4).
if [[ -n "$RESUME_STEP" ]]; then
  log "resume requested at step $RESUME_STEP; continuing to $NUM_ROLLOUT_STAGE2 rollouts"
  CMD+=(--num-rollout "$NUM_ROLLOUT_STAGE2")
fi

if [[ "${DRY_RUN:-0}" == "1" ]]; then
  log "dry run; resolved command:"
  printf '  %q' "${CMD[@]}"
  printf '\n'
  exit 0
fi

log "launching Miles main (911f271) colocate; TMPDIR=$TMPDIR AGENT_SERVER_URL=<rendered-at-runtime>"
exec "${CMD[@]}" "$@"
