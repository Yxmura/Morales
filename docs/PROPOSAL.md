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
tasks and five web/CTF tasks) using stock `DeepSeek-V4-Flash-0731` through a
hosted API or a local GPU. The aggregate JSON will record pass@1, verifier
acceptance, refusal rate, and wall time, with no prompts, target data, traces,
flags, or solutions.

## Preemptible run and cost model

The run targets a single 8-GPU B300 node at 24K sequence length, 60 rollouts,
G=8, and weights-only checkpoints with rolling upload. Spot billing is capped:
the provider bills the dynamic spot rate but never above a configured maximum,
so the worst-case compute line is `node-hours * GPUs * cap`, known in advance.

`configs/preemptible_budget.py` takes the cap, the CPU host rate, storage, and
the API allowance as flags, subtracts the wall clock lost to preemption (one
checkpoint window plus one restart per reclaim), and reports how many rollout
steps fit. `--require-steps` turns the target into a precondition rather than a
hope, and exits non-zero when the plan does not reach it.

Preemption is also why the launch saves every two steps: at a long interval a
reclaim discards hours of rollouts. The model is a decision tool, not a quote.
Run it with the step time measured by a two-step smoke, and cut Stage 2 rather
than a safety gate if the target does not fit.

Neither this page nor the README quotes a fixed figure; both point at the same
command, so the two cannot drift apart. Teacher API rates in
`teacher_policy.py` (Tier 1, and the Ergo fallback at its per-million-token
price) are request-level prices for hint calls, not training spend.

No compute has been purchased or claimed.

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

## What a run changes

Stage 0 is CPU-only plumbing. The preemptible run turns it into a measured
post-training job: one model, one launch contract, one safety gate, and an
evaluation record that someone else can reproduce. A failed run is inspectable
at its last checkpoint instead of consuming the whole plan.
