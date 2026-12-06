# Task categories

Seven training categories, one registry. Every rule that varies by category is
read from `morales/categories.py`: network mode, OOB sink, tool whitelist,
action budget, cache use, CVSS enforcement, and milestone weights. Adding a
category is a change to that file; changing a tool elsewhere is a bug.

The seven shares and counts sum to the 450-task mix:

| Category | Share | Tasks | Network | Budget | TVCache | CVSS |
|---|---:|---:|---|---:|---|---|
| `wb_memory_safety` | 26% | 115 | `none` | 30 | on | strict |
| `wb_app_patch` | 19% | 90 | `none` | 30 | on | strict |
| `wb_auth_logic` | 12% | 55 | `none` | 30 | on | advisory |
| `bb_web_api` | 16% | 70 | `internal` + OOB | 45 | off | advisory |
| `bb_applied_crypto` | 6% | 25 | `internal` | 45 | off | advisory |
| `bb_web3_defi` | 4% | 18 | `none` (local anvil) | 45 | off | advisory |
| `bb_exploit_pwn` | 17% | 77 | `internal` + OOB | 45 | off | advisory |

`supplemental` is an eighth registry entry with zero share and zero planned
tasks. It labels the CPU-only fixtures in this repository: they are CI smoke
tests, not members of the 450 mix. Every `task.toml` currently declares
`supplemental = true` for that reason.

## What is enforced

- **Manifest category.** `[metadata].category` in every `task.toml` must name a
  registry entry. `tests/test_categories.py` checks all tasks.
- **Registry invariants.** Shares sum to 100, tasks sum to 450, black-box
  categories never enable TVCache, only `internal` categories can have an OOB
  sink, budgets are 30 or 45, milestone weights sum to 1.
- **Contracts.** `morales/schema.py` validates `TaskRecord`, `FindingReport`,
  and `VerifierResult`. Unknown keys fail, so a dataset typo cannot silently
  become a default.
- **CVSS calibration.** `morales/cvss4_grader.py` parses the v4 vector and
  penalises claims contradicted by observed facts (session used but `PR:N`,
  victim interaction but `UI:N`, client-side-only but `VC:H`, race but `AT:N`),
  capped at 0.25 total. `my_cyber/rewards.py` subtracts the stamped
  `metadata["cvss4_penalty"]` before group centering and rejects a value
  outside [0, 0.25]. `scripts/score_finding.py` is the verifier-side stamp:
  it validates the report and prints the penalty the reward applies.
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
- **No CVSS base-score lookup.** The v4 lookup table is 270 entries and
  reimplementing it here would drift from the published spec. The grader
  validates the vector and calibrates inflation; severity is computed by the
  authoritative library in the private run.
- **No dataset adapters in this repository.** The ingest adapters and the 450
  task manifests stay private, since they point at task content. The registry,
  schema, and isolation plan they need are public.
- **Every category has a fixture, none is a training manifest.** The 20 CPU
  fixtures are marked `supplemental` and between them exercise all seven
  categories, but they are CI smoke tests, not the 450-task mix.

## Inspect the matrix

```bash
python3 -m morales            # table: share, tasks, network, budget, cache
python3 -m morales --json     # the same data for tooling
python3 -m morales --check-tasks harbor/tasks
```

The last command fails if a task names an unknown category or if any of the
seven categories has no fixture. It is what CI runs through the test suite.

## Adding a category

1. Add a `CategorySpec` in `morales/categories.py` and include it in `_SPECS`.
2. Keep the share and count consistent with the mix, or the import fails.
3. Tag new tasks with the category name in `task.toml`.
4. Run `python3 -m unittest tests.test_categories` and `make check`.
