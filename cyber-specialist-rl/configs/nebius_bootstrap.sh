#!/usr/bin/env bash
# Nebius uk-south1 bootstrap for the public scaffold.
#
# Verified against docs.nebius.com on 2026-12-05:
#   * nebius quotas quota-allowance get-by-name --name --parent-id --region
#   * nebius billing pricing-policy create --compute-instance-spec-v1-platform
#     --pricing-max-price-v1-max-price (max price per GPU hour)
#   * nebius mk8s node-group create --template-resources-platform
#     --template-resources-preset --template-preemptible
#     --template-spot-pricing-policy-id
#     --template-local-disks-config-kubelet-ephemeral
#
# Dry run by default: it prints every command and changes nothing. Set APPLY=1
# to run them. Replace every <PLACEHOLDER> first; the script refuses to apply
# while a required placeholder remains.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

APPLY="${APPLY:-0}"
PROJECT_ID="${PROJECT_ID:-<PROJECT_ID>}"
CLUSTER_ID="${CLUSTER_ID:-<K8S_CLUSTER_ID>}"
REGION="${REGION:-uk-south1}"
GPU_PLATFORM="${GPU_PLATFORM:-gpu-b300-sxm}"
GPU_PRESET="${GPU_PRESET:-8gpu-192vcpu-2768gb}"
CPU_PLATFORM="${CPU_PLATFORM:-cpu-d3}"
CPU_PRESET="${CPU_PRESET:-64vcpu-256gb}"
MAX_PRICE="${MAX_PRICE:-6.00}"
POLICY_NAME="${POLICY_NAME:-cyber-rl-b300-cap}"
PRICING_POLICY_ID_OVERRIDE="${PRICING_POLICY_ID:-}"
GPU_NODES="${GPU_NODES:-1}"
CPU_NODES="${CPU_NODES:-1}"
GPU_DRIVERS_PRESET="${GPU_DRIVERS_PRESET:-<GPU_DRIVERS_PRESET>}"
MANIFEST="${MANIFEST:-${SCRIPT_DIR}/nebius_uk_south1_k8s.yaml}"

log() { printf '[nebius-bootstrap] %s\n' "$*" >&2; }
die() { printf '[nebius-bootstrap] ERROR: %s\n' "$*" >&2; exit 2; }

show() {
  log "would run:"
  printf '  %q' "$@"
  printf '\n'
}

require_value() {
  local name="$1" value="$2"
  [[ -n "$value" && "$value" != "<"*">" ]] || die "$name is still a placeholder"
}

if [[ "$APPLY" == "1" ]]; then
  command -v nebius >/dev/null 2>&1 || die "nebius CLI is not installed"
  command -v kubectl >/dev/null 2>&1 || die "kubectl is not installed"
  command -v python3 >/dev/null 2>&1 || die "python3 is required"
fi

[[ "$REGION" == "uk-south1" ]] || log "region is $REGION; the budget plan pins uk-south1"

# 1. Quota: the B300 quota defaults to 0 in every region.
QUOTA_CMD=(
  nebius quotas quota-allowance get-by-name
  --name compute.instance.gpu.b300
  --parent-id "$PROJECT_ID"
  --region "$REGION"
)
if [[ "$APPLY" == "1" ]]; then
  require_value PROJECT_ID "$PROJECT_ID"
  "${QUOTA_CMD[@]}"
else
  show "${QUOTA_CMD[@]}"
fi

# 2. Pricing policy: maximum spot price per GPU hour. A resource stops when
# the spot price exceeds this cap.
if [[ -n "$PRICING_POLICY_ID_OVERRIDE" ]]; then
  PRICING_POLICY_ID="$PRICING_POLICY_ID_OVERRIDE"
  log "using existing pricing policy $PRICING_POLICY_ID"
elif [[ "$APPLY" == "1" ]]; then
  require_value PROJECT_ID "$PROJECT_ID"
  policy_json="$(
    nebius billing pricing-policy create \
      --parent-id "$PROJECT_ID" \
      --name "$POLICY_NAME" \
      --compute-instance-spec-v1-platform "$GPU_PLATFORM" \
      --pricing-max-price-v1-max-price "$MAX_PRICE" \
      --format json
  )"
  PRICING_POLICY_ID="$(
    python3 -c 'import json, sys; print(json.load(sys.stdin)["metadata"]["id"])' <<<"$policy_json"
  )"
  log "created pricing policy $PRICING_POLICY_ID at max $MAX_PRICE USD/GPU-hr"
else
  show nebius billing pricing-policy create \
    --parent-id "$PROJECT_ID" \
    --name "$POLICY_NAME" \
    --compute-instance-spec-v1-platform "$GPU_PLATFORM" \
    --pricing-max-price-v1-max-price "$MAX_PRICE"
  PRICING_POLICY_ID="<PRICING_POLICY_ID>"
fi

# 3. GPU node group: preemptible, local SSD exposed as kubelet ephemeral.
GPU_NG_CMD=(
  nebius mk8s node-group create
  --parent-id "$CLUSTER_ID"
  --name cyber-rl-gpu
  --fixed-node-count "$GPU_NODES"
  --template-resources-platform "$GPU_PLATFORM"
  --template-resources-preset "$GPU_PRESET"
  --template-preemptible
  --template-spot-pricing-policy-id "$PRICING_POLICY_ID"
  --template-local-disks-config-kubelet-ephemeral
  --template-gpu-settings-drivers-preset "$GPU_DRIVERS_PRESET"
)
if [[ "$APPLY" == "1" ]]; then
  require_value CLUSTER_ID "$CLUSTER_ID"
  require_value PRICING_POLICY_ID "$PRICING_POLICY_ID"
  require_value GPU_DRIVERS_PRESET "$GPU_DRIVERS_PRESET"
  "${GPU_NG_CMD[@]}"
else
  show "${GPU_NG_CMD[@]}"
fi

# 4. CPU node group: on-demand only. Only GPU platforms offer preemptible VMs.
CPU_NG_CMD=(
  nebius mk8s node-group create
  --parent-id "$CLUSTER_ID"
  --name cyber-rl-cpu
  --fixed-node-count "$CPU_NODES"
  --template-on-demand
  --template-resources-platform "$CPU_PLATFORM"
  --template-resources-preset "$CPU_PRESET"
)
if [[ "$APPLY" == "1" ]]; then
  "${CPU_NG_CMD[@]}"
else
  show "${CPU_NG_CMD[@]}"
fi

# 5. Apply the workload, config, and network policies.
APPLY_CMD=(kubectl apply -f "$MANIFEST")
if [[ "$APPLY" == "1" ]]; then
  "${APPLY_CMD[@]}"
else
  show "${APPLY_CMD[@]}"
fi

log "done (apply=$APPLY, region=$REGION, cap=$MAX_PRICE USD/GPU-hr)"
