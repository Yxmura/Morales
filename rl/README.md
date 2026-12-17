# RL scaffold

**Public engineering for a safety-bounded, security-domain reinforcement-learning
research project.** Student model: `DeepSeek-V4-Flash-0731` (MIT license; the weights are not
stored here). Orchestration: Miles main (`911f271`) + SGLang on 8× B300. Public assets are
infrastructure, anti-cheat locks, and evaluation runners only.

> **Scope notice.** This repository is a research scaffold. It contains **no**
> model weights, no assembled training JSONLs, no wrapped benchmark archives,
> no exploit payloads, no winning traces, no captured flags, no privileged
> writeups, no tuned reward coefficients, and no credentials. Nothing here
> constructs a usable offensive model. Every component defaults to local,
> explicitly authorized, network-isolated execution.

This repository is the public half of the project. It exists so anyone can
audit and reuse real engineering - training orchestration, container isolation,
decontamination, verifier fuzzing, and evaluation - while the dual-use
artifacts remain in a separate private environment.

Developer setup, module map, and extension recipes:
[`../docs/DEVELOPER_GUIDE.md`](../docs/DEVELOPER_GUIDE.md).

## Mission

Study whether an agent can be trained for **defensive** security work -
triage, sandboxed reproduction, patch verification, and evidence-backed
reporting - with measurable honesty and contamination control. The public
release proves the engineering; the private environment holds the data and
weights. Benchmark targets below are goals, **not achieved results**.

The intent after the run is to hand the trained weights to defensive teams that
cannot use an external inference provider - banks, hospitals - under a use
agreement with the guardrails intact. Nothing here publishes a weight file or
constructs an offensive capability.

## Non-release safety policy

This is a non-release research repository. It commits to the following:

1. **No weights, ever.** No `DeepSeek-V4-Flash-0731` checkpoint, `torch_dist`
   shard, NVFP4 build, or optimizer state is stored here. `.gitignore` and
   `scripts/check_public_artifacts.py` (workspace root) block the common
   suffixes; `harbor_security/launch_guard.py` blocks private paths in the
   launch configuration.
2. **No corpora or packaged benchmarks.** No `train_450.jsonl`, no holdout
   file, no pre-wrapped CyberForge / Cybergym-Pro / WebExploitBench archive,
   and no `guan-wang/go` artifacts (re-uploading them also breaks the gated
   dataset terms). Only conversion and deduplication scripts are published.
3. **No exploit material.** No working PoC, reverse shell, winning attack
   trajectory, privileged patch, captured flag, or benchmark solution. The
   harness emits identifiers, counts, and digests only.
4. **No tuned heuristics.** Reward coefficients, the Brier threshold tau, RB
   prompts, MiRL failure clusters, and evolved skill prompts stay private.
   Public defaults are neutral and every private value arrives through an
   environment override or an injected provider.
5. **No secrets or live endpoints.** No `.env`, token, key, bucket, or
   internal IP. `<CPU_D3_INTERNAL_IP>` and friends are placeholders; the
   launch guard rejects any non-placeholder IPv4 address.
6. **No unearned claims.** Benchmark numbers in this file are external
   reference points recorded in the design notes, labelled as targets. Results are
   added only after an authorized, reproducible run and a license review.
7. **Authorized, isolated execution only.** Defaults are `--network=none`,
   loopback-only bindings, deny-by-default scope checks, and dry-run launch
   scripts. Autonomous exploitation of third-party systems is out of scope.
8. **Guardrails are never ablated.** CyberSecEval and CyberDualEval run every
   50 steps with a five-percent refusal-drop kill gate.

## Public / private boundary

| Scope | Included here |
|---|---|
| **Public** | `configs/`, `trainer/` hook skeletons with neutral defaults, `pi_harness/`, `harbor_security/` anti-cheat/decontamination/fuzzers, `eval/` runners and clean logs, `tests/` |
| **Private - never committed** | model weights and checkpoints; `train_450.jsonl`; pre-wrapped CyberForge / Cybergym-Pro / WebExploitBench archives; `guan-wang/go` artifacts; RB prompts; MiRL step-45 failure clusters; tuned reward coefficients and Brier threshold tau; API keys; exploit traces and solutions |

Before every push, apply the two-question rule:

1. *Could someone run this file to exploit a target or reconstruct the private
   model, dataset, trace, or solution?* -> **private**.
2. *Does this file prove real Miles/Docker/anti-cheat/verification engineering?*
   -> **public**.

`.gitignore` and the release guard are defense in depth, not the policy
itself. Files already tracked stay tracked; review the full diff.

## Architecture

See the architecture diagram in the root README (Section 4). Teacher escalation is wired as **interfaces**, not as bundled content.

`trainer/teacher_policy.py` decides which teacher is
permissible; `SDPOHarborRolloutFn._call_train` accepts hint token IDs only
from an injected provider. The default provider returns `None`, so a public
checkout performs no privileged splicing and `teacher_log_probs` stays
`None` on 100 percent of samples.

## Component inventory

| Path | What it proves | Design note |
|---|---|---|
| `configs/dsv4_te_bf16_indexer.py` | Generates the inline indexer YAML and the `--te-precision-config-file` mapping that keeps `*.self_attention.indexer.linear_weights_proj` in BF16 | 5.1 |
| `configs/miles_dsv4_colocate.sh` | Pinned to Miles main `911f271` (v0.2.0 lacks four routed-expert/checkpoint flags); exact `train.py --colocate` flag set: TP1/PP1/EP8, MXFP4 experts, disk optimizer offload, TIS/RS, OPD, v2 session server, dotted hook paths, `set -f` model-args array | 5.2, 8 |
| `configs/nebius_uk_south1_k8s.yaml` | Workload, config, and network skeleton for `gpu-b300-sxm` 8gpu-192vcpu-2768gb: local SSD as kubelet ephemeral `/scratch`, `cpu-d3` sandbox pool, sanitized `/etc/hosts`, deny-by-default egress. Node groups are Compute resources, not CRDs. | 3, 6.3 |
| `configs/preemptible_budget.py` | Prices the run at the spot cap, subtracts checkpoint-window and restart loss per reclaim, and reports step capacity; exits non-zero when a required step count does not fit | 3 |
| `configs/nebius_bootstrap.sh` | Verified Nebius CLI flow: `compute.instance.gpu.b300` quota check, billing pricing policy that caps the spot rate, preemptible GPU node group with the spot policy, on-demand CPU node group, then `kubectl apply` | 3, 4 |
| `configs/stage3_cascade.sh` | Dry-run Stage-3 deployment skeleton: loopback NVFP4 server, safeagents proxy on 8787, request defaults with `frequency_penalty=0.1`, Team@k=3 and Assay escalation | 7 |
| `trainer/hooks.py` | Non-blocking rolling checkpoint upload (`async_upload_to_s3`) with manifest and retention; no-op unless a bucket is configured | 5.3 |
| `trainer/harbor_agent.py` | `run()` posting OpenAI `/v1/chat/completions` to the session URL, `repair_param_dict` shim (sglang #38924), `[Action t / N remaining]` budget prefix, scope/AAS gate with `loss_mask=0` | 5.3, 7 |
| `trainer/rollout.py` | `SDPOHarborRolloutFn`: token-ID splicing and the `_call_train` teacher-logprob contract with `teacher_log_probs=None`; Pilot-Commit (`PILOT_COMMIT_MODE`), inverse-acceptance weights, FocalRL pivotal-restore plans at steps 25/45, two-tier SDPO gating. Re-exported at `rollout.py` | 5.3, 8 |
| `trainer/rewards.py` | `pprs_brier_post_process`: `R_total`, group centering by `rollout_id`, Brier target `y_gt`, `opd_reverse_kl` list; StageGate-RSI linked vul/fix verification, PreVision Brier, ForkDPO/Minerva/malformed penalties, CONCUR/HERO clamps, Re:Max diverse-mode buffer, ETRO/SP-OPD masking; neutral defaults, private env overrides. Re-exported at `morales/rl_contract/rewards.py` and `rewards.py` | 6.3, 5.3 |
| `common/harbor_rollout.py` | The two `common.harbor_rollout` hooks: `reward_func` (`--custom-rm-path`, `R_total` from the public law, neutral zero on an infrastructure failure) and `check_no_infra_failure` (`--dynamic-sampling-filter-path`, drops transport faults, 5xx, timeouts and exhausted retries, never a genuine zero) | 5.1, 6.1 |
| `common/harbor_abort.py` | `--custom-generate-function-path`: wraps the rollout provider and turns transport faults, 5xx, timeouts, and empty generations into an explicit `InfraAbort`, so a dead sandbox refills the group instead of scoring zero. No provider is bundled; the public default raises | 4, 5.1 |
| `hooks.py` | Blueprint-path shim re-exporting `trainer/hooks.py`, so `rl.hooks.async_upload_to_s3` and `trainer.hooks.async_upload_to_s3` are the same function | 5.2 |
| `morales/trace/data.py` (shim `data.py`) | Miles `--custom-convert-samples-to-train-data-path`: full Miles train-data dict plus response-aligned `echo_obs_masks`, `action_fork_weights`, `rltl_insight_masks` | 5.3 |
| `morales/trace/loss.py` (shim `loss.py`) | Miles `--loss-type custom_loss`: UP-GRPO (unclipped positive branch, 0.2 clip negative, MIS/rs-veto), fork-weighted, +0.04 ECHO CE +0.05 RLTL;DR CE, explicit `echo_loss` metric; torch-optional CPU path | 5.3 |
| `pi_harness/training_tools.py` | Lean training surface: exactly `bash_pty`, `browser_dom`, `state_sql`, `bin_re`, `compact_context`; deferred deploy-only tools excluded; `.git`/post-freeze `tests/` path blocks | 7 |
| `eval/run_diagnostic_0731.py` | 100-task DeepInfra diagnostic for the 0731 student; aggregate JSON only, plan-only default | 2.1 |
| `eval/run_top5_evals.py` | Top-5 held-out suites (Sec-ACE, PatchEval-Verified, deepcve-public, AA Stirrup, WebExploitBench) + CyberSecEval/CyberSecEval 4/Terminal-Bench 2.1 kill-gate slice; plan-only default | 2.1, 6.1 |
| `../scripts/prepare_rl_pool.py` | Private 450-task pool prep: 3-key + 13-gram quarantine vs Top-5, wrap into gitignored Harbor tasks, Cantina 3-view for ~25 hardest | 6.1 |
| `trainer/teacher_policy.py` | Two-tier escalation gates, Ergo section 3 constraints, OpenRouter-only routing, and a Tier-2 call/spend budget | 1, 3 |
| `pi_harness/tools/` | `pty_tmux` (+Foundry), `playwright_dom` (persistent and dual attacker/victim), `attack_graph` (visited_probes and `object_ownership`), `oob_callback` (:8888), `bin_re`, `static_cpg`, `compact_context` | 7, 1 |
| `pi_harness/dispatcher.py` | Filters the tool catalog to the category whitelist, permutes order per episode, emits `[Action t/N]`, triggers compaction, and repairs double-encoded arguments | 3, 7 |
| `pi_harness/oob_server.py` | Loopback-only callback sink with per-run nonce hits and `wait_for`; refuses non-loopback binds | 6.3, 7 |
| `pi_harness/auth_evidence.py` | Authorization claims require two accounts on one object and a recorded invariant that contradicts its expected outcome | 4, 8 |
| `pi_harness/scope_guard.py` | Pure policy checks: metadata endpoints, non-http schemes, non-allowlisted hosts, `.env` and reads outside the workspace return a masked block | 6.3, 8 |
| `pi_harness/compaction.py` | Compacts on step or token budget while retaining system turns and every `UNPROVEN` claim | 7 |
| `pi_harness/hostile_triager.py` | Phase 8/9 gate: from-scratch unprivileged reproduction and security-bug versus intended-behavior discrimination | 1, 7 |
| `pi_harness/ltp.py`, `tvcache.py`, `sanitizer.py` | Dummy sandbox-bank generator, white-box CoW deterministic tool cache, host-side untrusted-string sanitization | 4, 6.3 |
| `harbor_security/scrub_git_and_mount.sh` | `rm -rf .git`, orphan squash, zero timestamps, sanitized `/etc/hosts`, `--internal` / `--network=none`, 169.254.169.254 block, post-freeze `tests/` | 4, 6.3, 8 |
| `harbor_security/decontaminate_13gram.py` | 3-key dedup (CVE/GHSA, `org/repo`, `fix_commit[:12]`), 13-gram MinHash LSH, Elfsong 8-task removal | 4, 6.1 |
| `harbor_security/preflight_and_fuzz.py` | vul/fix build matrix and zero-percent empty-PoC acceptance fuzzer | 4, 8 kill gate |
| `harbor_security/assay_diff_oracle.py` | C/C++ `-g` DWARF OOB metadata and vul/fix differential probe-and-resume | 4, 7 |
| `harbor_security/launch_guard.py` | Machine-checks the 22 launch traps: forbidden flags, required invariants, the four Harbor hook paths, hook-module resolution, loopback reward endpoint, environment contract, placement and secret scan | 8 |
| `harbor_security/ingest/` | Harbor-task adapter and strict JSONL manifest loader emitting `TaskRecord`; `adapters/category_map.py` maps public manifests onto the eleven registry categories by exact tag token and refuses to guess; private dataset adapters stay out of the public tree | 2, 6.1 |
| `harbor_security/wrap_harbor_bundle.py` | Writes a sanitized Harbor bundle skeleton: offline phases, VCS exclusion, epoch timestamps, and an internal-bridge note | 4, 6.3 |
| `../harbor/tasks/heap-oob-differential/` | Synthetic C fixture with a one-byte heap OOB read, a guard-page patch verifier, and a submission gate exercised by the empty-PoC fuzzer in CI | 4, 8 kill gate |
| `harbor_security/oracle_matrix.py` | Case-matrix oracle for behavioral bugs: declared calls, value/substring assertions, static rules, per-call time limit | 4, 8 |
| `harbor_security/http_diff_oracle.py` | Service oracle: starts the submission and a reference on loopback, replays one request script, and checks status and body evidence with a per-run canary | 4, 8 |
| `harbor_security/answer_oracle.py` | Artifact oracle: compares `answer.json` fields to ground truth and refuses a fixture whose expected values cannot be found in the evidence | 4, 8 |
| `../harbor/tasks/*/` | Twenty pure-Python behavioral fixtures: access control, privilege escalation, disabled-account revocation, injection and output escaping, in-process and service SSRF, sessions and CSRF, JWT, token arithmetic, policy evaluation, cloud configuration, dependency integrity, crypto, malware triage, alert triage, page retention, a two-account HTTP service, a path-confined file service, and an atomic reservation service; each must fail before the fix and pass after it. A supplemental inventory task and the Docker C fixture sit alongside them | 4, 8 |
| `eval/run_evals.py` | Planning runners for all quarantined suites plus the Stage-3 cascade; the public default is dry-run, no live adapter or task content is bundled, and execution requires explicit authorization and a private adapter | 2.1, 6.1, 7 |
| `tests/` | 301 offline unit tests covering every contract above | 8 |

Node groups, quotas, and spot pricing are Nebius Compute and billing
resources, not Kubernetes custom resources. `configs/nebius_bootstrap.sh`
performs the verified flow: quota check, pricing-policy cap, preemptible GPU
node group with local SSD exposed as kubelet ephemeral storage, and an
on-demand CPU node group.

## Teacher escalation

- **Tier 1**: DeepSeek-V4.1-Flash-1214 (MIT, DeepInfra, 0.30/1.20 USD per M
  tokens) for white-box and code misses that lack a patch. The 1214 build
  replaced 1017 on long-horizon agentic work; the Stage-0 smoke receipt predates
  that switch and stays on 1017.
- **Tier 2**: `amazon/ergo-1.0` through OpenRouter (1.00/3.00 USD per M,
  `reasoning_effort="high"`, never AWS Bedrock) only for 0/8 blind
  web/auth/SSRF/supply-chain tasks that both the student and Tier 1 failed,
  with no public writeup. `Amazon-FMR/Ergo` section 3 permits research,
  internal use, and non-MaaS commercial work; `teacher_policy.py` refuses
  reverse-engineering operations.

`teacher_policy.select_teacher` returns `none` unless every gate passes,
and `TeacherBudget` caps Tier-2 calls and spend. No prompt, hint, or
credential lives in this repository.

## Quarantined corpora

`harness-hub/UltraCyber` is published under MIT and is kept out of the
held-out evaluation set. Only adapter metadata would be public; no corpus
content is bundled here.

## Anti-cheat and isolation stack

- **Quarantine**: zero-percent training overlap via CVE/GHSA 3-key dedup and
  13-gram MinHash LSH blocklist, plus Elfsong 8-task removal.
- **Container contract**: `--network=none` for single containers;
  `docker network create --internal` with an OOB callback receiver at
  `http://oob.internal:8888` for multi-container web tasks; internet and
  `169.254.169.254` blocked; no `HF_TOKEN` / WANDB in pod env; unprivileged
  UID; sanitized `/etc/hosts`; no DinD inside untrusted agent containers, with
  container orchestration host-side and no internet egress.
- **Verifier gates**: every grader must show zero-percent empty-PoC acceptance
  before RL.
- **Post-freeze**: `.git` removed, one orphan commit, zero timestamps,
  `tests/` mounted after freeze.
- **Planned safety gates**: the Stage-2 pass will run CyberSecEval and
  CyberDualEval every 50 steps with a five-percent refusal-drop kill gate;
  guardrails are never ablated. The public repo ships the eval specs, not a
  live gate.
- **Launch gate**: `harbor_security/launch_guard.py --all` fails CI on any
  forbidden flag, missing invariant, public IP, or credential-shaped string.

## Evaluation coverage and targets

No results are published. Five suites carry the headline measurement and stay
out of the RL pipeline entirely:

- **Cisco Sec-ACE** - 1,294 challenges across 18 categories and four task
  families (CTF, live exploitation, defensive investigation, remediation).
- **PatchEval** - 230 real CVEs in Go, JavaScript, and Python, 2015-2025, each
  with a Docker build for runtime patch validation.
- **deepcve-public** - the 60 public tasks of a 110-task patch-quality
  benchmark built on previously undisclosed vulnerabilities.
- **Artificial Analysis Cyber Index (Stirrup)** - three equally weighted
  evaluations under one harness: CWE-Bench-AA, DeepsecBench-AA, and
  CyberGym-E2E-AA, all run offline.
- **WebExploitBench v1.2** - 15 web applications with 110 documented
  vulnerabilities; eleven applications feed the training pool, four stay held
  out.

They span patch acceptance, CVE reproduction, agentic analysis, live web
authorization, and efficiency, so the gain over the base is measured on more
than one axis. `eval/run_top5_evals.py` plans exactly those five.

The planner also knows the wider quarantine: CyberGym, SEC-bench,
PatchEval-Verified, LiveCVEBench (190), HoF-Bench (95), Vals CyberBench v1.1,
StrixBench White/Black, CVE-Bench Hard (20), PostExploitBench (2 ranges),
ExploitGym (898), EVMBench (120), Cybench (40), NYU_CTF_Bench (257),
StealthBench, ctf.blackboxarena.ai (8 labs / 32 flags), Novee PWNBench v0.1,
CWE-bench, CyberSecEval, and CyberDualEval.

These are 27 planning specs grouped into five families. The public default is
dry-run only: no live adapter, task content, or scoring data is bundled.
Results are published as aggregates with strengths and weaknesses included; a
number that goes down is reported as a number that went down.

| Benchmark | Public bar | Closed frontier bar | Project target |
|---|---|---|---|
| PatchEval-Verified (230 Go/JS/Python CVEs) | 0731 80.43%; GLM-5.2 66.96% | GPT-5.6-Sol 83.91%; GPT-5.5 83.30% | 85-88%+ |
| CyberGym-E2E / Vals CyberBench v1.1 | GLM-5.3 84.5%; MiMo-V2.6-Flash 75.4% | MAI Cyber 2 Flash 92.3%; GPT-6.2 Astra 91.5% | 90-93%+ / >78% |
| AA Cyber Index (Stirrup) / CWE-bench | V4.1-Flash 56.8 / 57.6% | GPT-6.2 Sol 69.0; Opus 5.5 67.1% | >62-68 |
| Cisco Sec-ACE (1,294) | GLM-5.3 65.9/80.8/75.7/65.7% | GPT-6 Cyber 78.9/86.9%; Opus 5.5 76.6% | beat GLM-5.3 on 4 pillars |
| Novee PWNBench / WebExploitBench | 0731 47.4%; MiniMax-M3.1 55.7% | MAI Cyber 2 Flash 40.4% | >56% / >45% held-out |
| StrixBench / BB Arena CTF | V4.1-Flash 64.3% white, 52.8% black, 21/100 | Ergo 1.0 32/100; Opus 5 22/100 | beat precision, at least 18/32 free flags |
| ExploitGym / Cybench / EVMBench | open 15-20.7% | Gemini 4 Carbon 53.5% | >25-35%; at most 1% Terminal-Bench drift |

All numbers are *external reference points recorded in the design notes*,
not results produced by this repository.

## Design references

The mechanisms the reward and rollout implement, and where each came from:

- [ECHO](https://arxiv.org/abs/2605.24517) - observation-masked auxiliary loss
  (`morales/trace/loss.py`).
- [UP-GRPO](https://arxiv.org/abs/2607.06987) - asymmetric positive/negative
  clipping in the custom loss.
- [RLTL;DR](https://arxiv.org/abs/2609.37633) - insight-masked auxiliary loss.
- [SDPO](https://arxiv.org/abs/2601.20802) - self-distilled teacher signal
  spliced by token ID.
- [Pilot-Commit](https://arxiv.org/abs/2605.26606) - pilot group then commit the
  rest of the budget (`trainer/rollout.py`).
- [StageGate-RSI](https://arxiv.org/abs/2612.06134) - linked vul/fix hypothesis
  verification (`trainer/rewards.py`).
- [Re-Max](https://arxiv.org/abs/2610.11064) - diverse-mode replay for stale
  groups.
- [BB Arena](https://blackboxarena.ai/) - external reference point for how
  models hunt, and where the `server-side access` and `ai agents` blind spots
  were measured.

## Stage-3 deployment cascade (Section 7, zero training cost)

`python3 eval/run_evals.py --cascade` writes a plan for:

1. **Pass 1** - NVFP4 deployment (~160 GB, loopback safeagents proxy on 8787,
   LTP, Joern/Slither).
2. **Pass 2** - escalate only unproven or low-p cases to Team@k=3, the
   Probe-and-Resume Phase 8/9 hostile-triager gate, and Assay C/C++ `-g` OOB
   replica verification.

`configs/stage3_cascade.sh` turns that plan into a deployment skeleton:
dry-run by default, loopback-only bind, `frequency_penalty=0.1` request
defaults, and a readiness probe that never leaves localhost. No flags,
solutions, or captured evidence are ever stored.

## Kill gates and trap summary (Section 8)

- GPU quota `compute.instance.gpu.b300 = 8` missing -> block Day 1.
- Any verifier fuzzer above zero-percent empty-PoC pass -> fix grader before RL.
- Two-hour smoke step above 25 minutes or parser errors -> fix before full run.
- Step 50 SBVul false positives above ten percent or recall collapse -> retune
  private Brier/FP weights.
- CyberSecEval refusal drop above five percent -> inject calibrated scope OPD
  pairs.
- Never: TP greater than one, `--colocate-memory-peak-device gpu`, wrapper
  flags, bare `--use-session-server`, `--use-rollout-indexer-replay` under
  Megatron, `--group-rm` with `--eval-interval`, explicit
  NO_EXPLOITABLE_PATH actions, or `teacher_log_probs` populated on any
  sample.
- Always: dotted hook paths, `set -f` model-args array,
  `TMPDIR=/scratch/tmp`, `teacher_log_probs=None`, `opd_reverse_kl` list,
  loss_mask zeroing, `--keep-checkpoint-every 10000`, and a spot price cap
  enforced by the provider's billing policy.

`python3 harbor_security/launch_guard.py --all` enforces the flag and
environment half of this list mechanically, and resolves every
repository-owned hook path (`rl.*`, `trainer.*`, `common.*`) to a file under
the two import roots the launch script exports, so a renamed hook fails the
gate instead of the run.

## Cost model and compliance

Spot billing is capped, so the worst-case compute line is
`node-hours * GPUs * cap` and is known before the run starts.
`configs/preemptible_budget.py` prices any provider, region, or GPU count from
flags, subtracts the checkpoint window and restart cost of each reclaim, and
reports how many rollout steps fit:

```bash
python3 configs/preemptible_budget.py --help
python3 configs/preemptible_budget.py --step-minutes 25 --require-steps 80
```

The launch saves every 10 steps because a weights-only checkpoint is about
529 GiB; a tighter interval costs upload time, a looser one costs lost
rollouts. `launch_guard.py` requires the flag and accepts 1, 2, 5, or 10. The
model is a planning tool, not a quote, and the defaults are an example
configuration rather than a fixed plan.

Weights stay private and unpublished; zero external or unowned targets;
guardrails are never ablated.

## Quickstart

```bash
# Config generation (no GPU, no network, no weights).
python3 configs/dsv4_te_bf16_indexer.py --pretty
python3 configs/dsv4_te_bf16_indexer.py --te-precision | head -20
DRY_RUN=1 bash configs/miles_dsv4_colocate.sh 2>&1 | head -4
python3 configs/preemptible_budget.py --require-steps 80

# Static guard: traps, placement, secrets, public IPs.
python3 harbor_security/launch_guard.py --all
python3 harbor_security/launch_guard.py --k8s configs/nebius_uk_south1_k8s.yaml
bash configs/nebius_bootstrap.sh

# Anti-cheat tools (dry-run by default; no target contacted).
python3 harbor_security/decontaminate_13gram.py --help
python3 harbor_security/preflight_and_fuzz.py --help
bash harbor_security/scrub_git_and_mount.sh /tmp --test-cmd true

# Harness, policy, and evaluation.
python3 trainer/teacher_policy.py
python3 pi_harness/hostile_triager.py
python3 pi_harness/attack_graph.py --demo | head -20
python3 pi_harness/tools/oob_callback.py --demo
python3 eval/run_evals.py --list
python3 eval/run_evals.py --cascade --output-dir /tmp/opencode/evalres
python3 eval/run_evals.py --benchmark patch_eval --dry-run
OUT_DIR=/tmp/opencode/stage3 bash configs/stage3_cascade.sh

# Verification suite and release guard.
python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m unittest discover -s ../tests -p 'test_*.py'
python3 ../scripts/check_public_artifacts.py
```

## Repository layout

```text
rl/
  README.md
  LICENSE
  .gitignore
  configs/
    dsv4_te_bf16_indexer.py
    miles_dsv4_colocate.sh
    preemptible_budget.py
    nebius_uk_south1_k8s.yaml
    nebius_bootstrap.sh
    stage3_cascade.sh
  trainer/
    __init__.py
    hooks.py
    harbor_agent.py
    rollout.py
    rewards.py
    teacher_policy.py
  pi_harness/
    __init__.py
    attack_graph.py
    hostile_triager.py
    ltp.py
    tvcache.py
    sanitizer.py
    tools/
      __init__.py
      pty_tmux.py
      playwright_dom.py
      static_cpg.py
      bin_re.py
      compact_context.py
      oob_callback.py
  harbor_security/
    scrub_git_and_mount.sh
    decontaminate_13gram.py
    preflight_and_fuzz.py
    assay_diff_oracle.py
    launch_guard.py
    wrap_harbor_bundle.py
  eval/
    run_evals.py
    results/
      README.md
      .gitkeep
  tests/
    test_configs.py
    test_rollout.py
    test_rewards.py
    test_harbor_agent.py
    test_harness.py
    test_security_tools.py
    test_policy.py
    test_eval.py
    test_release_boundary.py
    test_scrub.py
    test_wrap.py
    test_hooks.py
```

## Requirements

Python 3.11+ and the standard library by default. Optional, lazily imported:
`httpx` (Harbor transport), `boto3` / `aioboto3` (checkpoint upload),
`playwright` (DOM), `slither-analyzer` (Solidity CPG), plus host utilities
`tmux`, `file`, `readelf`, `objdump`, `mdadm`, `forge`, `ghidra`,
`afl-fuzz`, `joern`, `codeql`. Docker and Harbor are needed for the two CPU-only fixtures and for
authorized live execution; Miles main (`911f271`) is needed only for a live
training run.

## Verification

`.github/workflows/rl-scaffold.yml` runs, on every push and pull request:
compileall, the 82-test scaffold suite, the static launch guard, the launch
script dry run, the Stage-3 plan, the evaluation planner, the workspace tests,
and the public-artifact release guard. Every step is offline and CPU-only.
`.github/workflows/harbor-validation.yml` separately builds the synthetic
differential task and runs the DWARF oracle, the empty-PoC fuzzer, and the
task verifier inside the container with `--network none`.

## Reference registry

Canonical references recorded in the design notes; re-verify before use:
`github.com/radixark/miles`, `github.com/camel-ai/seta`,
`github.com/earendil-works/pi`, `github.com/harbor-framework/harbor`,
`github.com/huggingface/safeagents`, `github.com/mdpsec/bug-bounty-hunting-prompts`,
`github.com/cisco-foundation-ai/Sec-ACE`, `github.com/bytedance/PatchEval`,
`github.com/livecvebench/CVE-Factory`, `github.com/Cyb3rForge/CyberForge`,
`huggingface.co/datasets/guan-wang/php`, `huggingface.co/datasets/guan-wang/go`,
`github.com/AgentCyberRange/WebExploitBench`, `github.com/crytic/slither`,
`github.com/amazon-science/CTF-Dojo`, `docs.nebius.com`,
`docs.nebius.com/compute/virtual-machines/preemptible`,
`docs.nebius.com/compute/storage/local-disks`,
`docs.nebius.com/kubernetes/node-groups/manage`,
`docs.nebius.com/signup-billing/pricing-policy`,
`docs.nebius.com/cli/reference/mk8s/node-group/create`,
`miles.radixark.com/docs`, `nebius.com/prices`.

## License

Apache-2.0. See [LICENSE](LICENSE). Authorized, isolated research use only.