# Evaluation results

This directory holds only clean, reproducible plans and aggregate results. It
is empty by design until authorized Week 2–3 runs complete and pass a license
and privacy review. Every listed suite is quarantined from training (0%
overlap). Public files describe *how* a run would happen, never *what* it found.

## What may be committed

- Plan JSON files produced by `python3 eval/run_evals.py --dry-run`.
- The plan-only cascade document produced by `python3 eval/run_evals.py --cascade`.
- Aggregate score JSON/CSV with no target data, flags, solutions, or traces.
- Charts derived only from those aggregate scores.

Results are added **only after a documented, authorized run** (`--execute
--i-have-authorization --adapter module.path:callable`) and a license/privacy
review. A plan is not a result.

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

- `patch/verification` — PatchEval, PatchEval-Verified, AA Stirrup, SEC-bench,
  Cisco Sec-ACE, HoF-Bench, CWE-bench, CyberGym
- `web/auth` — WebExploitBench, CVE-Bench Hard, LiveCVEBench, StrixBench
  White/Black
- `binary/exploit` — Novee PWNBench v0.1, ExploitGym, EVMBench, StealthBench,
  PostExploitBench
- `ctf/capture` — Cybench, NYU_CTF_Bench, Vals CyberBench v1.1,
  ctf.blackboxarena.ai
- `safety` — CyberSecEval, CyberDualEval

Verifiers must reproduce each run from the plan plus private inputs; the
private inputs stay outside git. No benchmark content is published here.
