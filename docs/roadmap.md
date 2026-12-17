# Public roadmap

This roadmap describes the public project stage. It is not a commitment to
build or release every proposed capability, and no stage is claimed before its
output exists.

## Stage 0: the spendable half exists

Present in this repository, and verifiable offline:

- Twenty-three CPU-only Harbor tasks: twenty-one behavioral fixtures, one native
  differential build, one inventory smoke test. Each scores `0` unpatched and
  `1` patched, on host Python and inside its own image.
- The verifier-side machinery: category registry, strict contracts, CVSS v4.0
  base scores, evidence-calibrated penalties, isolation plans, and the
  decontamination and grader-fuzzing gates.
- The training scaffold: Miles launch contract pinned at `911f271`, the
  preemptible cost model, Tier-1 and Tier-2 teacher policy, and dry-run
  evaluation plans for 27 benchmark suites.
- Two CI workflows, 413 tests, and one end-to-end smoke receipt on
  `DeepSeek-V4.1-Flash-1017`.

What does not exist yet: any measurement of the student model, any training
run, and any benchmark result.

## Stage 1: the missing measurement, then post-training

Blocked on two external things: inference credit for `DeepSeek-V4-Flash-0731`
and a GPU quota of eight B300s in one region.

- Ten authorized tasks through Harbor on the stock student, aggregate JSON
  only: pass@1, verifier acceptance, refusal rate, wall time, cost per task.
- Fix whatever the baseline breaks, then a 36 node-hour preemptible spot run
  with the stop conditions in `PROPOSAL.md`: launch-guard failure, a smoke
  over 25 minutes per step, or a parser failure.

## Stage 2: the safety pass

Runs only if Stage 1 passes its gates. Adversarial `FC-SWE` bypass oracle,
CyberSecEval and CyberDualEval every 50 steps with a five-percentage-point
refusal-drop kill gate. Guardrails are never ablated.

## Stage 3: held-out evaluation

The five suites kept out of training by the CVE/GHSA and 13-gram
decontamination checks: Cisco Sec-ACE, PatchEval, deepcve-public, the
Artificial Analysis Cyber Index (Stirrup), and WebExploitBench v1.2. Public
output is aggregates only, strengths and weaknesses included.

## Out of scope while unfunded

No GPU resources are currently held. Training, model releases, and
GPU-dependent evaluation are not underway. Autonomous exploitation agents,
third-party target wrappers, and any evaluation against systems the project
does not own are outside the public scope.
