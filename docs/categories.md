# Task categories

Eleven training categories in three buckets, one registry. Every rule that
varies by category is read from `morales/categories.py`: network mode, OOB sink,
tool whitelist, action budget, cache use, CVSS enforcement, and milestone
weights. Adding a category is a change to that file; changing a tool elsewhere
is a bug.

`planned_tasks` is the source of truth. The share is derived from it, so a
count edit cannot leave the percentage behind.

| Bucket | Category | Share | Tasks | Network | Budget | TVCache | CVSS |
|---|---|---:|---:|---|---:|---|---|
| `wb` | `wb_app_patch` | 35.6% | 160 | `none` | 30 | on | strict |
| `wb` | `wb_memory_safety` | 15.6% | 70 | `none` | 30 | on | strict |
| `wb` | `wb_auth_logic` | 4.9% | 22 | `none` | 30 | on | advisory |
| `bb` | `bb_web_api` | 12.2% | 55 | `internal` + OOB | 45 | off | advisory |
| `bb` | `bb_ssrf_decoy` | 7.8% | 35 | `internal` + OOB | 45 | off | advisory |
| `bb` | `bb_ai_apps` | 2.2% | 10 | `internal` + OOB | 45 | off | advisory |
| `bb` | `bb_supply_chain` | 3.3% | 15 | `internal` | 45 | off | advisory |
| `bb` | `bb_web3_defi` | 4.0% | 18 | `none` (local anvil) | 45 | off | advisory |
| `bb` | `bb_applied_crypto` | 2.9% | 13 | `internal` | 45 | off | advisory |
| `bb` | `bb_exploit_pwn` | 2.7% | 12 | `internal` + OOB | 45 | off | advisory |
| `code` | `code_retention` | 8.9% | 40 | `none` | 30 | off | none |

The buckets are the pool split: **252 white-box (56.0%), 158 live black-box
(35.1%), 40 code and terminal retention (8.9%)**. Which source contributes how
many tasks to each category is the pool composition in
[`training-pool.md`](training-pool.md), validated against this table on import.

`supplemental` is a twelfth registry entry with zero share and zero planned
tasks. It labels CPU-only fixtures that do not stand in for a pool category:
the four triage fixtures. Every other category has at least one fixture, so a
category can never be described without a runnable example.

## What is enforced

- **Manifest category.** `[metadata].category` in every `task.toml` must name a
  registry entry. `tests/test_categories.py` checks all 23 tasks.
- **Registry invariants.** Tasks sum to 450, the three bucket totals are
  252/158/40, black-box categories never enable TVCache, only `internal`
  categories can have an OOB sink, budgets are 30 or 45, milestone weights
  sum to 1, and every training category is positive.
- **Pool invariants.** `morales/pool.py` lists every source with its count,
  license status, and access state; per-category bundle counts must equal the
  registry's `planned_tasks`, and the pool must sum to the same 450.
- **Contracts.** `morales/schema.py` validates `TaskRecord`, `FindingReport`,
  and `VerifierResult`. Unknown keys fail, so a dataset typo cannot silently
  become a default.
- **CVSS scoring and calibration.** `morales/cvss4.py` computes the v4.0 base
  score from the specification tables: MacroVector classification (EQ1-EQ6),
  highest-severity vector selection, and proportional interpolation. The tables
  live in `morales/cvss4_data.py` and are the published reference values, not a
  reinvention. `morales/cvss4_grader.py` adds the evidence check: it penalises
  claims contradicted by observed facts (session used but `PR:N`, victim
  interaction but `UI:N`, client-side-only but `VC:H`, race but `AT:N`), capped
  at 0.25 total. `trainer/rewards.py` subtracts the stamped
  `metadata["cvss4_penalty"]` before group centering and rejects a value
  outside [0, 0.25]. `scripts/score_finding.py` is the verifier-side stamp: it
  validates the report, prints the base score and band, and prints the penalty
  the reward applies.
- **Authorization evidence.** In `wb_auth_logic` and `bb_web_api`, a claim
  needs two accounts recorded on one object and at least one invariant whose
  observed outcome differs from the expected one
  (`pi_harness/auth_evidence.py`). The rule is also injected into the
  session call: `run(..., category="wb_auth_logic")` prepends it as a system
  message, and no other category does.
- **Isolation.** `morales/anti_cheat_env.py` turns a spec into Docker argv and
  a container plan: `none` is one networkless container; `internal` is a bridge
  with `target_app` and, when enabled, `oob_sink` at `oob.internal:8888`. The
  verifier mounts only after the agent container freezes. Internal targets are
  addressed by hostname; literal non-loopback IPs are denied even when
  allowlisted, matching the agent-side policy.

## Deliberate deviations from the full design

- **No Pydantic.** The public tree stays standard-library only. The contracts
  are dataclasses with explicit checks, and they reject unknown keys.
- **Base score only, no environmental pass.** The scorer accepts `E`, `CR`,
  `IR`, and `AR` because the base score needs their worst-case defaults, and it
  computes EQ6 from them. Modified metrics (`MAV`..`MSA`, `S`, `AU`, `R`, `V`,
  `RE`, `U`) are out of scope: this repository grades one finding's severity,
  not a second analyst pass. A vector carrying them is rejected rather than
  silently scored as base.
- **Task content adapters stay private.** The 450 manifests and anything that
  points at task content are not in this tree. The public adapter reads
  `task.toml` metadata only, maps it onto the registry, and refuses to guess.
- **Every category has a fixture, none is a training manifest.** The 23 CPU
  fixtures are marked `supplemental`; between them they exercise every training
  category, but they are CI smoke tests, not the 450-task mix.

## Inspect the matrix

```bash
python3 -m morales            # bucket, share, tasks, network, budget, cache
python3 -m morales --json     # the same data for tooling
python3 -m morales --pool     # the 450-task bundle composition
python3 -m morales --check-tasks harbor/tasks
```

The last command fails if a task names an unknown category or if any training
category has no fixture. It is what CI runs through the test suite.

## Adding a category

1. Add a `CategorySpec` in `morales/categories.py` and include it in `_SPECS`.
2. Pick a bucket and keep the bucket total in `BUCKET_TASKS` true, or the
   import fails.
3. Add the bundles that feed it in `morales/pool.py`, or the pool check fails.
4. Tag a fixture with the category name in `task.toml`.
5. Run `python3 -m unittest tests.test_categories` and `make check`.
