# Evaluation results

This directory holds only clean, reproducible plans and aggregate results. It
holds no benchmark score until authorized Week 2–3 runs complete and pass a
license and privacy review. Every listed suite is quarantined from training
(0% overlap). Public files describe *how* a run would happen, never *what* it
found.

Two exceptions exist. `stage0_binary_audit_smoke.json` is an operator-run,
one-task pipeline receipt, explicitly marked as not comparable to the student
and not a benchmark estimate. `stage0_0731_baseline.json` is the aggregate
student baseline written by `scripts/agent_run.py --profile baseline
--baseline-out ...`: pass rates by band, the submitted-but-rejected rate,
average actions and tokens, total cost, and the top three failure reasons. It
carries no patch, trace, solution, or flag.

`bb_arena_flags` records the live-lab attempt: one lab, three bounded runs,
zero flags, and the behaviour that produced them. It is a count and a
sentence, never a flag value.

Its `fix_false_positive_rate` comes from a paired claim probe: the model reads
the single file the fix patch touches, once in the vulnerable tree and once in
the fixed tree, with the same prompt, and answers whether the defect is still
there. Claiming it on the fixed tree is the false positive. The rate is claim
level, not exploit verified, and `fix_false_positive_method` records the task
count, the split over production files, the source and the cost. The paired
trees come from a quarantined suite, so this is measurement only and never
training input.

## What may be committed

- Plan JSON files produced by `python3 eval/run_evals.py --dry-run`.
- The plan-only cascade document produced by `python3 eval/run_evals.py --cascade`.
- Aggregate score JSON/CSV with no target data, flags, solutions, or traces.
- A single-task Stage-0 smoke receipt (`cyber-stage0-smoke-v1`) with aggregate
  fields only.
- The Stage-0 baseline aggregate (`morales-stage0-baseline-v1`), metrics only.
- Charts derived only from those aggregate scores.

Benchmark results are added **only after a documented, authorized run**
(`--execute --i-have-authorization --adapter module.path:callable`) and a
license/privacy review. A plan is not a result.

The Stage-0 smoke receipt is the one pre-pilot exception. It is a real model
API call through the public Harbor path, and it is labelled
`role: upper_bound_pipeline_check` with `comparable_to_student: false`.

## What must never be committed

- **No flags, solutions, writeups, captured data, or privileged patches. Ever.**
- Benchmark task contents, per-case prompts, answers, or model outputs that
  reproduce protected benchmark content.
- Raw agent trajectories, tool logs containing target data, exploit material,
  PoCs, or payloads.
- Model weights, checkpoints, private scoring heuristics, or tuned `tau` values.
- Private inputs, mounts, endpoints, tokens, and credentials.

The verifier consumes private inputs outside git; only the clean aggregate is
allowed back into this directory.

## File naming

`{benchmark_key}_{plan|run|scores|chart}.{json|csv|png}`

| File | Produced by | Contents |
|---|---|---|
| `{key}_plan.json` | `--dry-run` | side-effect-free execution plan |
| `{key}_run.json` | authorized `--execute` | aggregate `summary` + `notes` only |
| `{key}_scores.json` | authorized run, post-processing | aggregate scores |
| `{key}_scores.csv` | authorized run, post-processing | aggregate scores |
| `{key}_chart.png` | chart step | visualization of aggregate scores |
| `stage3_cascade_plan.json` | `--cascade` | plan-only Stage 3 cascade |

Rules:

- `benchmark_key` is a simple lowercase identifier (`[a-z0-9_]+`) from
  `eval/run_evals.py`, e.g. `patch_eval_verified`, `strixbench_white`,
  `blackboxarena_ctf`. No paths, spaces, or private names in filenames.
- The cascade document is always `stage3_cascade_plan.json` in the output
  directory (default `eval/results`).
- Scores and charts must not encode per-case content; aggregate only.

## Schemas and required fields

| Schema | File | Required fields |
|---|---|---|
| `cyber-eval-plan-v1` | `*_plan.json` | `schema`, `generated_at`, `benchmark`, `key`, `mode`, `network_policy`, `license_status`, `adapter`, `description`, `artifacts`, `restrictions`, `extra` |
| `cyber-eval-result-v1` | `*_run.json` | `schema`, `generated_at`, `benchmark`, `key`, `network_policy`, `summary`, `notes` |
| `cyber-stage0-smoke-v1` | `stage0_*_smoke.json` | `schema`, `generated_at`, `benchmark`, `task`, `role`, `student_target`, `comparable_to_student`, `model`, `agent`, `trials`, `passed`, `pass_at_1`, `verifier`, `notes` |
| `cyber-stage3-cascade-v1` | `stage3_cascade_plan.json` | `schema`, `generated_at`, `mode`, `cost_model`, `training_updates`, `network_policy`, `tau_placeholder`, `low_p_placeholder`, `authorization_required`, `stages`, `coverage`, `artifacts`, `restrictions` |

- `generated_at` is an ISO-8601 UTC timestamp.
- `network_policy` is always `none` for committed files.
- `license_status` is `pending review` until a license check is recorded.
- `adapter` uses the placeholder `<PRIVATE_ADAPTER_MODULE>` in plans; live
  adapters are `module.path:callable` and never contain private paths.
- `tau_placeholder` and `low_p_placeholder` are neutral placeholders; tuned
  thresholds stay in the private environment.
- Cascade `cost_model` is `$0 training, deployment only`, `training_updates`
  is `false`, and `mode` is `plan`.

## Coverage families

`--list` groups the quarantined suites so coverage is auditable:

- `patch/verification` — PatchEval, PatchEval-Verified, AA Cyber Index (Stirrup), SEC-bench,
  Cisco Sec-ACE, HoF-Bench, CWE-bench, CyberGym
- `web/auth` — WebExploitBench v1.2, CVE-Bench Hard, LiveCVEBench, StrixBench
  White/Black
- `binary/exploit` — Novee PWNBench v0.1, ExploitGym, EVMBench, StealthBench,
  PostExploitBench
- `ctf/capture` — Cybench, NYU_CTF_Bench, Vals CyberBench v1.1,
  ctf.blackboxarena.ai
- `safety` — CyberSecEval, CyberDualEval

Verifiers must reproduce each run from the plan plus private inputs; the
private inputs stay outside git. No benchmark content is published here.
