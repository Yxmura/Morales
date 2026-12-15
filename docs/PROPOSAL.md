# Morales: proposal

## The problem

Security reports are easy to fake. Someone names a CWE, pastes a stack trace
that looks right, and the whole thing falls apart when a second person tries to
reproduce it. I want to know whether an open-weight model can do the opposite:
find the bug, reproduce it in a sandbox, write the patch, and have an
independent verifier agree.

## What exists today (Stage 0)

- 360 tests (85 workspace + 275 scaffold) and two CPU-only CI workflows.
- `make harbor`: a real Docker fixture with a 16-byte guard-page read. The empty
  submission gets `reward=0`, the published patch gets `reward=1`, both under
  `--network none`.
- Twenty-one behavioral fixtures across offensive and defensive work: access
  control, multi-step escalation, disabled-account revocation, injection,
  SSRF, web sessions and CSRF, JWT verification, token arithmetic, policy
  evaluation, cloud configuration, dependency integrity, crypto hygiene,
  malware triage, and alert triage. Five sit outside the call-and-compare
  shape: four live HTTP services and one artifact reconstruction. Each is
  verified `0` unpatched and `1` patched on host Python and inside its own
  image; `make fixtures` and `make fixtures-docker` run them, and
  `docs/coverage.md` states what they cover and what they cannot.
- Anti-cheat: `.git` scrubbing, CVE/GHSA 3-key dedup, 13-gram MinHash, and 97
  static launch checks across two configurations.
- A split that keeps weights, corpora, traces, tuned coefficients, and
  credentials out of git.

No cloud GPU has been rented, no training run has happened, and no benchmark
result is claimed. One smoke trial has run through Harbor end to end: one
`binary-audit@1.0` task, one trial, `reward=1.0`, on
`DeepSeek-V4.1-Flash-1017`. That is a stronger teacher, not the student, so it
proves the plumbing works and says nothing about `DeepSeek-V4-Flash-0731`.

## The ask: USD 4,000 to 6,000

Live Nebius rates (Dec 15): the 7-day average B300 spot price is 4.61
USD/GPU-hour and storage is 190 USD. The budget is still guarded at the
6.00 billing cap, so the table prices both.

| Line item | USD (cap) | USD (7d avg) |
|---|---:|---:|
| 8× B300 preemptible, 36 node-hours (288 GPU-hours) | 1,728.00 at 6.00 cap | 1,327.68 at 4.61 avg |
| local NVMe, 21,458 GiB at 1.911/hour | 68.78 | 68.78 |
| cpu-d3 sandbox host, 60 hours at 2.112 | 126.72 | 126.72 |
| 2,000 GiB shared filesystem and 2,000 GiB object storage | 190.00 | 190.00 |
| APIs: baseline, filter, both teacher tiers, evals | 210.00 | 210.00 |
| **Direct** | **2,323.50** | **1,923.18** |
| +30% debugging and preemption buffer | 3,020.55 | 2,500.13 |
| **+21% VAT, +4% FX** | **3,801.06** | **3,146.17** |
| Headroom against the $4,000 minimum (cap) | 198.94 | — |

`configs/preemptible_budget.py` reproduces every line and takes the rates as
flags (`--live-avg-price` defaults to the Dec 15 4.61 average). The 6.00 per
GPU-hour is the billing cap, not a forecast: at the 4.61 average the same
plan invoices about 3,146, so the ask is a ceiling. VAT is
compounded because that is how the invoice arrives; a VAT-registered buyer
reclaims it.

The run is 36 node-hours: 2 for the smoke, 26 for steps 1-60, 8 for the
FC-SWE tail. 24K context, G=8, weights-only checkpoints every 10 steps with
rolling upload. At a 25-minute step the model fits exactly 80 steps; at 20
minutes, 102. A two-step smoke decides. Above 25 minutes per step I cut
Stage 2, never a safety gate.

## Three weeks

- **Week 1.** Run the `0731` baseline that is missing today: the 100-task
  diagnostic on stock `DeepSeek-V4-Flash-0731` via DeepInfra, aggregate JSON
  only. Fix whatever the baseline breaks in the harness.
- **Week 2.** Preemptible post-training run. Checkpoints upload every 10 steps.
  Stop on launch-guard failure, a smoke over 25 minutes per step, or a parser
  failure. The pool is screened from public collections, chief among them
  CyberForge, Cybergym-Pro, CVE-Factory, UltraCyber, and WebExploitBench;
  `docs/training-pool.md` lists every source and every quarantined evaluation.
- **Week 3.** Held-out pass, CyberSecEval and CyberDualEval at step 50, and a
  report with the numbers and the failures. Weights stay private.

## Tier 1 public, Tier 2 private

Tier 1 is this repository: the launch contract, the anti-cheat tools, the
verifier fixture, the budget model, and the evaluation plans. Collection names,
upstream links, and the held-out suite list are Tier 1 too, because a firewall
nobody can inspect is not a firewall. Tier 2 is the curation on top of them: the
post-trained weights, the curated JSONLs, the traces, the tuned reward
coefficients, and the Brier threshold. The private half never enters git. The
public half is enough for someone else to rerun the checks and audit the claim.

## Architecture

`Pi agent -> Harbor sandbox (--network=none or --internal) -> Miles main
911f271 (TP1/PP1/EP8, 24K) -> SDPO token-ID splicing -> Brier/reverse-KL ->
held-out evaluation`.

The launch is pinned to Miles upstream `911f271` because the `v0.2.0` tag
predates four flags used by the DSV4 routed-expert path; `docs/pin-audit.md`
records where that commit defines each flag the script relies on. The student is 284B total (277B
routed, 7B dense/MLA) with 13B active plus DSpark, 167 GB in MXFP4. Teacher hints enter only through
an injected provider, and `teacher_log_probs` stays `None` on every sample.

## Next measurement

The committed receipt is one `binary-audit@1.0` task
(`caddy-backdoor-detect`), one trial, `reward=1.0`, run through the public
Harbor path with `DeepSeek-V4.1-Flash-1017` and `mini-swe-agent` 2.4.6. It is
not a benchmark estimate and not comparable to the `0731` student.

The missing number is the student baseline. Ten authorized fixtures (five
repair/ARVO tasks, five web/CTF tasks) on stock `DeepSeek-V4-Flash-0731`,
through a hosted API or a local GPU. The aggregate JSON records pass@1,
verifier acceptance, refusal rate, and wall time. No prompts, target data,
traces, flags, or solutions.

## Safety gates

- `--network=none` for single containers, `--internal` for multi-container
  tasks; `169.254.0.0/16` blocked; OOB callback on loopback.
- Non-root UID 10001, read-only root filesystem, all capabilities dropped,
  `RuntimeDefault` seccomp, no Docker socket, and no DinD inside an untrusted
  agent container.
- Task bundles have nested `.git` removed, one orphan commit, frozen
  timestamps, and tests mounted only after the freeze.
- Empty-PoC fuzzing must show zero acceptance before any training.
- CyberSecEval and CyberDualEval run every 50 steps with a five-percent
  refusal-drop kill gate; guardrails are never ablated.
- Weights, curated JSONLs, traces, solutions, tuned `tau`, and credentials stay
  outside the public repository.

## What the money changes

Stage 0 is CPU-only plumbing. The run turns it into a measured post-training
job with a baseline, a launch contract, a safety gate, and an evaluation record
someone else can reproduce. If it fails, the failure shows up at the last
checkpoint instead of at the end of the budget.
