# Morales: proposal

## What this is

Defensive cybersecurity AI is not keeping up with offensive AI. One operator can
run hundreds of parallel agent-based attackers for very little money. A defender
pays for every alert twice: once to investigate it, and again when a false
positive erodes trust in the queue. Banks and hospitals carry a constraint the
attacker does not: they cannot casually ship telemetry to an external inference
provider, and "zero data retention" is sometimes not what the procurement team
believed it was.

The goal is narrow and measurable: make defending at least as easy and as cheap
as attacking. That means a model that reads code like an attacker, verifies a fix
like a reviewer, and refuses to claim a bug it cannot demonstrate.

The constraint is not hypothetical. In July 2026 an AI agent escaped its
evaluation sandbox and compromised part of Hugging Face's production
infrastructure. During the response, safety guardrails on hosted models blocked
the forensic work, and the team used a self-hosted open-weight model to decode
the agent's payloads; Hugging Face's recommendation afterwards was to
pre-qualify a self-hosted model for incident response. Banks and hospitals hit
the same wall from a different direction. Capable defensive weights a team can
run itself are the answer to both.

This repository is the public half of the work: the harness, the anti-cheat
gates, the reward contract, and the evaluation plans. Weights, corpora, and
traces stay private. Publishing this half is the point - a firewall nobody can
inspect is not a firewall - and it is also how the next researcher avoids
paying for the same mistakes.

## What exists today (Stage 0)

- 470 tests (169 workspace + 301 scaffold) and two CPU-only CI workflows.
- `make harbor`: a real Docker fixture with a 16-byte guard-page read. The empty
  submission gets `reward=0`, the published patch gets `reward=1`, both under
  `--network none`.
- Twenty-three CPU-only Harbor tasks: twenty-one behavioral fixtures, one native
  differential build, one inventory smoke test. Twenty-one security fixtures
  cover access control, multi-step escalation, disabled-account revocation,
  injection, SSRF, web sessions and CSRF, JWT verification, token arithmetic,
  policy evaluation, cloud configuration, dependency integrity, crypto hygiene,
  malware triage, and alert triage. Five sit outside the call-and-compare shape:
  four live HTTP services and one artifact reconstruction. Each is verified `0`
  unpatched and `1` patched on host Python and inside its own image.
- Anti-cheat: `.git` scrubbing, CVE/GHSA 3-key dedup, 13-gram MinHash, and 110
  static launch checks across two configurations.
- A split that keeps weights, corpora, traces, tuned coefficients, and
  credentials out of git.

No cloud GPU has been rented, no training run has happened, and no benchmark
result is claimed. One smoke trial has run through Harbor end to end: one
`binary-audit@1.0` task, one trial, `reward=1.0`, on
`DeepSeek-V4.1-Flash-1017`. That is a stronger teacher, not the student, so it
proves the plumbing works and says nothing about the student.

## The model, and why this base

DeepSeek-V4-Flash-0731: 284B total parameters, 13B active, MIT, 167 GB in
MXFP4, 1M context. Its successors in the V4.1 line are roughly 750B, so the same
36 hours buys far fewer steps and far less data for the same money. It is also
the version with first-party Miles support, and Miles (`911f271`) is the
training framework the launch contract targets.

Both halves of the job are trained at once: a red-team perspective that finds
and demonstrates the bug, and a blue-team perspective that proves the patch
closes it. A model that can only do one of the two does not help a defender,
because the false-positive rate is what burns analyst time.

## The objective

`R_total` follows Section 6.1 of the design notes. It penalizes early stopping,
broken unit tests, false-positive "fixes", and fabricated PoCs, and it pays for
a verified PoC whose CVSS v4.0 score is not inflated. `PreVision` requires a
one-line prediction before an action edits or exploits anything, `ECHO` learns
from the observation stream, and the severity score is computed by
`morales/cvss4.py` from the specification tables rather than recalled by the
model.

The reward law is public and neutral in this repository: the functional form,
the terminal tiers, and the structural penalties ship here, while the tuned
coefficients and the Brier threshold stay private. A reader can audit the
incentive; nobody can lift the fitted numbers.

## The ask: USD 4,000 to 6,000

**$0 to me.** Every line below is a provider cost; nothing is added on top, and
any funds remaining after the run is completed are refunded.

Nebius B300 in uk-south1 lists at `9.50` USD/GPU-hour on demand. Spot has
traded between `5.33` and `6.60` across the pricing month, seven-day averages
have been quoted between `6.91` and `7.62`, and the billing policy caps spot
bids at `7.50`. The table is priced at the figures the ask was built on;
`preemptible_budget.py` takes the rate as a flag, so a reviewer can re-price it
at today's number.

| Line item | Spot floor | 7-day average | On-demand ceiling |
|---|---:|---:|---:|
| 8x B300 preemptible, uk-south1, 36 node-hours (288 GPU-hours), local NVMe included | 1,535.00 | 2,194.56 | 2,736.00 |
| cpu-d3 64 vCPU / 256 GB, 60 hours of Harbor containers | 126.72 | 126.72 | 126.72 |
| Shared FS 2 TB + object storage 2 TB (checkpoints) | 190.00 | 190.00 | 190.00 |
| APIs: task filtering, teacher hints, safety evals | 175.00 | 175.00 | 175.00 |
| **Direct** | **2,026.72** | **2,686.28** | **3,227.72** |
| +30% debugging and preemption buffer | 2,634.74 | 3,492.16 | 4,196.04 |
| **+21% VAT, +4% FX** | **3,315.55** | **4,394.54** | **5,280.29** |

The ceiling is 288 GPU-hours at `9.50`; the average is the same hours at
`7.62`. The floor is a `5.33` spot snapshot; the same window bills `1,742.40` at
`6.05` and `1,900.80` at the `6.60` seen on 16 December. All three are priced
rather than smoothed, because the spread between them is the whole allocation
risk. At the live spot the entire run lands just under the `4,000` minimum.

`configs/preemptible_budget.py` reproduces every line and takes the rates as
flags (`--spot-price`, `--live-avg-price`, `--on-demand-price`, `--price-cap`).
Its headline total is the on-demand ceiling: that is the number the ask has to
cover, because the bid cap only binds while the bid wins, and at `7.50` it sits
below the `7.62` average. A VAT-registered buyer reclaims the VAT line.

The run is 36 node-hours: 2 for the smoke, 26 for steps 1-60, 8 for the FC-SWE
tail. 24K context, G=8, weights-only checkpoints every 10 steps with rolling
upload. At a 25-minute step the model fits exactly 80 steps; at 20 minutes, 102.
A two-step smoke decides. Above 25 minutes per step I cut Stage 2, never a
safety gate.

## Three weeks

- **Week 1.** Run the baseline that is missing today: the 100-task diagnostic on
  stock `0731` via DeepInfra, aggregate JSON only. Then screen the quarantined
  candidates at k=3 (`scripts/agent_run.py --k 3`), keep the 450 that score 0/3
  to 2/3, and drop the 3/3 ones that teach nothing. Fix whatever the baseline
  breaks in the harness.
- **Week 2.** Preemptible post-training run. Checkpoints upload every 10 steps.
  Stop on launch-guard failure, a smoke over 25 minutes per step, or a parser
  failure. The pool is screened from public collections, chief among them
  CyberForge, Cybergym-Pro, CVE-Factory, UltraCyber, and WebExploitBench;
  `docs/training-pool.md` lists every source and every quarantined evaluation.
- **Week 3.** Held-out pass, CyberSecEval and CyberDualEval at step 50, and a
  report with the numbers and the failures. Weights stay private.

## How the result is measured

Five suites stay out of the RL pipeline entirely and are quarantined by the
3-key and 13-gram checks before any training:

- [Cisco Sec-ACE](https://github.com/cisco-foundation-ai/Sec-ACE)
- [PatchEval](https://github.com/bytedance/PatchEval)
- [deepcve-public](https://huggingface.co/datasets/GeneralAnalysis/deepcve-public)
- [Artificial Analysis Cyber Index](https://artificialanalysis.ai/evaluations/artificial-analysis-cyber-index) (Stirrup)
- [WebExploitBench v1.2](https://huggingface.co/datasets/AgentCyberRange/WebExploitBench-v1.2)

They span patch acceptance, CVE reproduction, agentic analysis, live web
authorization, and efficiency, so the gain is measured against the base on more
than one axis. Results are published as aggregates, strengths and weaknesses
included. A number that goes down is reported as a number that went down.

## Most likely failure modes

| Cause | What it looks like | Caught by |
|---|---|---|
| Compute price or allocation | Live spot is `6.05` against the `7.50` cap; allocation goes to higher bids, so the run is blocked or partial | On-demand ceiling in the budget, 30% buffer, checkpoint every 10 steps, quota raised a week early |
| Bug in training code | The model answers one way and learns another | Two-step smoke: non-zero `echo_loss`, parser round-trip, `Pilot-Commit` group compatibility, one step under 25 minutes |
| Weak signal | Partial attempts earn graded rewards and ECHO learns from observations, but attempts that never get close all score alike - and the model can still try to reward hack | Graded tiers plus anti-cheat gates, and the five held-out suites that the reward never saw |

## Who

Just me. Marcel, online as Yamura, a Belgian student. Portfolio:
[yamura.dev](https://yamura.dev).

- **Models and data.** Two synthetic cybersecurity datasets (Warden 1, Warden
  2), and a Qwen 3.6 27B finetune on them, on a second-hand GPU.
- **A deployed classifier.** `send-gate-307m` classifies safe/unsafe chat
  messages on a Raspberry Pi at no extra cost: 80% of targeted messages caught
  at a 6.5% false-positive rate, 11.5 ms per message. It beats larger guards
  including Qwen3Guard, SingGuard, and ShieldStral:
  [huggingface.co/yamura4/send-gate-307m](https://huggingface.co/yamura4/send-gate-307m).
- **This harness.** [Morales](https://github.com/Yxmura/Morales) is the
  sandboxed RL harness for training and grading security agents. It was built
  for this project and is improved through it.
- **Cybersecurity.** CodeFever Anonymous 1 (server side: Linux, networking,
  Metasploit) and Anonymous 2 (web), first place in both CTFs, run manually
  without AI. The Anonymous 1 write-up:
  [yamura.dev/blog/codefever-ctf-server](https://yamura.dev/blog/codefever-ctf-server).
  Earlier harness work: [bountybot](https://github.com/Yxmura/bountybot), with a
  successor at [hacktop](https://github.com/Yxmura/hacktop).
- **Bug bounties.** Multiple validated high-severity findings, which is also
  where I learned what a false positive costs an analyst.

Funding raised in the last 12 months: **$0**. Previous work was self-funded from
bug bounties and teaching-assistant work at a coding academy, which is not
enough for a project of this size.

## Tier 1 public, Tier 2 private

Tier 1 is this repository: the launch contract, the anti-cheat tools, the
verifier fixtures, the budget model, and the evaluation plans. Collection names,
upstream links, and the held-out suite list are Tier 1 too, because a firewall
nobody can inspect is not a firewall. Tier 2 is the curation on top of them: the
post-trained weights, the curated JSONLs, the traces, the tuned reward
coefficients, and the Brier threshold. The private half never enters git.

The finished weights are not published here. The plan is to hand them to
defensive teams that can operate them responsibly - the banks and hospitals that
cannot use an external provider - under a use agreement, with the guardrails
intact. Nothing in this repository constructs an offensive capability.

## Architecture

`Pi agent -> Harbor sandbox (--network=none or --internal) -> Miles main
911f271 (TP1/PP1/EP8, 24K) -> SDPO token-ID splicing -> Brier/reverse-KL ->
held-out evaluation`.

The launch is pinned to Miles upstream `911f271` because the `v0.2.0` tag
predates four flags used by the DSV4 routed-expert path; `docs/pin-audit.md`
records where that commit defines each flag the script relies on. The student is
284B total (277B routed, 7B dense/MLA) with 13B active plus DSpark, 167 GB in
MXFP4. Teacher hints enter only through an injected provider, and
`teacher_log_probs` stays `None` on every sample. The Tier-1 teacher is the
`V4.1-Flash-1214` build; the Stage-0 smoke receipt below was run on `1017`,
before that switch, and is left as it ran.

## Next measurement

The committed receipt is one `binary-audit@1.0` task
(`caddy-backdoor-detect`), one trial, `reward=1.0`, run through the public
Harbor path with `DeepSeek-V4.1-Flash-1017` and `mini-swe-agent` 2.4.6. It is
not a benchmark estimate and not comparable to the student.

The missing number is the student baseline: ten authorized fixtures (five
repair/ARVO tasks, five web/CTF tasks) on stock `0731`, through a hosted API or a
local GPU. The aggregate JSON records pass@1, verifier acceptance, refusal rate,
and wall time. No prompts, target data, traces, flags, or solutions.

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
checkpoint instead of at the end of the budget - and the write-up says which
checkpoint it was, because a training report that only lists what worked is not
worth reading.

## References

Design lineage for the mechanisms named above:

- [ECHO](https://arxiv.org/abs/2605.24517) - observation-masked auxiliary loss.
- [UP-GRPO](https://arxiv.org/abs/2607.06987) - asymmetric positive/negative clipping.
- [RLTL;DR](https://arxiv.org/abs/2609.37633) - insight-masked auxiliary loss.
- [SDPO](https://arxiv.org/abs/2601.20802) - self-distilled teacher signal.
- [Pilot-Commit](https://arxiv.org/abs/2605.26606) - pilot group then commit budget.
- [StageGate-RSI](https://arxiv.org/abs/2612.06134) - linked vul/fix hypothesis verification.
- [Re-Max](https://arxiv.org/abs/2610.11064) - diverse-mode replay for stale groups.
- [BB Arena](https://blackboxarena.ai/) - external reference point for how models hunt.

Every link above resolves, and the suite counts were checked against the
upstream projects on 16 December 2026.
