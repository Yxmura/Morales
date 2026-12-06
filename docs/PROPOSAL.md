# Morales: one-page proposal

## Problem

Security work is easy to fake in prose. A report can name a CWE, paste a
plausible stack trace, and still collapse when someone tries to reproduce it.
The question here is narrow: can an open-weight model be trained to produce
security work that survives an unprivileged reproduction and a hostile
reviewer?

## What is built now (Stage 0)

- 132 tests (16 workspace + 116 scaffold) and two green CPU-only workflows.
- A real Docker differential fixture: a 16-byte guard-page out-of-bounds read,
  a vulnerable/fixed oracle, an empty-PoC submission gate, and both reward
  paths (`1` solved, `0` unpatched), all with `--network none`.
- Anti-cheat plumbing: `.git` scrubbing, CVE/GHSA 3-key dedup, 13-gram MinHash,
  and 91 static launch checks across two configurations.
- A public/private split that keeps weights, corpora, traces, tuned
  coefficients, and credentials out of git.

No cloud GPU has been rented and no benchmark result is claimed. One
hosted-API smoke trial has run through Harbor end to end: one
`binary-audit@1.0` task, one trial, `reward=1.0`. The model was
`DeepSeek-V4.1-Flash-1017`, a stronger teacher, so the result is not comparable
to the `DeepSeek-V4-Flash-0731` student.

## Architecture

`Pi agent -> Harbor sandbox (--network=none or --internal) -> Miles main
911f271 (TP1/PP1/EP8, 24K) -> SDPO token-ID splicing -> Brier/reverse-KL ->
held-out evaluation`.

The launch is pinned to Miles upstream `911f271` because the `v0.2.0` tag
predates four flags used by the DSV4 routed-expert path; a static audit of all
117 launch flags found them all on `911f271`. Teacher hints enter only through
an injected provider, and `teacher_log_probs` stays `None` on every sample.

## Stage-0 baseline (one task committed; ten tasks next)

The committed receipt is one `binary-audit@1.0` task (`caddy-backdoor-detect`),
one trial, `reward=1.0`, run through the public Harbor path with
`DeepSeek-V4.1-Flash-1017` and `mini-swe-agent` 2.4.6. It proves the model API,
container, and task verifier work together. It is not a benchmark estimate and
not comparable to the 0731 student.

The next step is a 10-task baseline on authorized fixtures (five repair/ARVO
tasks and five web/CTF tasks) using stock `DeepSeek-V4-Flash-0731` through an
API or the local 32 GB GPU. The aggregate JSON will record pass@1, verifier
acceptance, refusal rate, and wall time, with no prompts, target data, traces,
flags, or solutions.

## Preemptible run and cost

A reference run uses 60 node-hours of the 8x B300 node. Preemptible billing
never exceeds the spot cap, so USD 6.00 per GPU-hour is the ceiling: 480
GPU-hours, or 54 usable training hours once 10 expected reclaims are paid for
(a 20-minute checkpoint window plus a 20-minute restart, assuming a 6-hour
mean uptime; the smoke run replaces that assumption with observed reclaims).
Supporting hosts, storage, and the API allowance bring committed spend to
USD 3,250, leaving USD 700 of the USD 3,950 reference budget unspent.

| Line item | USD |
|---|---:|
| 8x B300 preemptible, 60 node-hours at the USD 6.00 cap | 2,880 |
| cpu-d3 sandbox host, 60 hours at USD 2.00 | 120 |
| 2 TB shared filesystem and 2 TB object storage, one month | 100 |
| API and egress | 150 |
| **Committed** | **3,250** |
| Headroom (unspent) | 700 |

`configs/preemptible_budget.py` reproduces the table and the capacity numbers,
including the preemption loss, and exits non-zero when a required step count
does not fit. Every input is a flag, so the model applies to any provider,
region, or GPU count; the numbers above are a reference configuration, not a
quote. At 20 minutes per rollout step the plan fits 162 steps; at 30
minutes, 105; at 38 minutes, 81. The 80-step plan (60 Stage-1 rollouts plus 20
Stage-2 rollouts) therefore holds while measured step time stays under 39
minutes. Checkpoints save every two steps, so a reclaim discards at most about
40 minutes of rollouts.

Stop conditions: launch guard failure, a two-step smoke projecting more than 39
minutes per step (cut Stage 2 rather than a safety gate), a parser failure, or a
step-50 safety gate that drops refusal by more than five percentage points.

The deliverable is one post-trained checkpoint that stays private, plus an
aggregate evaluation record. The checkpoint is not released, and no benchmark
claim is made until it has been reproduced.

## Safety gates

- `--network=none` for single containers, `--internal` for multi-container
  tasks; `169.254.0.0/16` blocked; OOB callback on loopback.
- Non-root UID 10001, read-only root filesystem, all capabilities dropped,
  `RuntimeDefault` seccomp, no Docker socket, and no DinD inside an untrusted
  agent container.
- Task bundles have nested `.git` removed, one orphan commit, frozen
  timestamps, and tests mounted only after the freeze.
- Empty-PoC fuzzing must show zero acceptance before any training.
- CyberSecEval and CyberDualEval are planned every 50 steps with a five-percent
  refusal-drop kill gate; guardrails are never ablated.
- Weights, curated JSONLs, traces, solutions, tuned `tau`, and credentials stay
  outside the public repository.

## What the money changes

Stage 0 is CPU-only plumbing. The preemptible run turns it into a measured
post-training job: one model, one launch contract, one safety gate, and an
evaluation record that someone else can reproduce. A failed run is inspectable
at its last checkpoint instead of consuming the whole budget.
