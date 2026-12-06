# Morales

Most security write-ups fail when someone else tries to reproduce them. This
repo builds the check instead of trusting the prose: an agent gets an isolated
sandbox and a task, and its answer is scored by running the patch against a
vulnerable and a fixed build. It is the public half of the project, runs
offline, and is meant to be reused on your own fixtures; the trained model and
its data stay private.

**Safety-bounded research on whether an open-weight model can do security
work that can be checked.**

[![Cyber specialist scaffold](https://github.com/Yxmura/Morales/actions/workflows/cyber-scaffold.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/cyber-scaffold.yml)
[![Harbor validation](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)

**What works today (no GPU, no API key):**

- `make check` runs 132 tests, the Harbor layout validator, the release guard,
  the docs link checker, and a dry run of the launch script in about four
  seconds.
- `make harbor` builds a Docker fixture that rejects an empty PoC
  (`reward=0`) and accepts the published patch (`reward=1`).
- `configs/preemptible_budget.py` prices a spot run at the billing cap and
  reports how many rollout steps fit.

No training run has been executed and no benchmark result is claimed.

The work is triage, sandboxed reproduction, patch validation, and evidence that
survives a hostile reviewer. Not "sound plausible" - reproduce the bug, write
the patch, and defend the result.

The student is `DeepSeek-V4-Flash-0731`, an open-weight 304B mixture of
experts (13B active, MIT). The planned run post-trains it with Miles on a
single 8-GPU B300 node at 24K context; the pinned commit and parallelism are
in the lineage section below.

The tooling runs today with Python and Docker; the static and container checks
need no GPU. Publishing now makes the isolation, decontamination,
verifier-fuzzing, and orchestration work inspectable before any compute is
spent, so anyone can run the same checks.

## What the checks catch

`make harbor` builds the synthetic fixture and runs the same verifier an agent
would face:

```text
$ make harbor
{"schema":"cyber-assay-diff-v1","iterations":16,"vul_abnormal":7,"fix_abnormal":0,"distinguishing":7}
{"iterations":32,"accepted":0,"acceptance_rate":0.0,"passed":true}
empty PoC        reward=0
reference patch  reward=1
```

An empty submission is rejected before compilation, and the published patch
passes every probe. Summary fields only; the full JSON includes DWARF
locations and per-iteration detail.

## Reviewer quick jump

| Area | What to inspect | Why it matters |
|---|---|---|
| Anti-cheat and decontamination | [`launch_guard.py`](cyber-specialist-rl/harbor_security/launch_guard.py), [`decontaminate_13gram.py`](cyber-specialist-rl/harbor_security/decontaminate_13gram.py), [`scrub_git_and_mount.sh`](cyber-specialist-rl/harbor_security/scrub_git_and_mount.sh), [`preflight_and_fuzz.py`](cyber-specialist-rl/harbor_security/preflight_and_fuzz.py) | 91 static launch checks, 13-gram MinHash, `.git`-free bundles, and a zero-empty-PoC gate. |
| Differential oracle and safety specs | [`assay_diff_oracle.py`](cyber-specialist-rl/harbor_security/assay_diff_oracle.py), [`teacher_policy.py`](cyber-specialist-rl/my_cyber/teacher_policy.py), [`run_evals.py`](cyber-specialist-rl/eval/run_evals.py) | Guard-page vul/fix oracle, Ergo/teacher gates, and the CyberSecEval / CyberDualEval specs. |
| Miles launch and live CI | [`miles_dsv4_colocate.sh`](cyber-specialist-rl/configs/miles_dsv4_colocate.sh), [workflows](.github/workflows/) | TP1/PP1/EP8 single-node contract; both workflows run on CPU. |

A one-page summary is in [`docs/PROPOSAL.md`](docs/PROPOSAL.md): problem,
architecture, Stage-0 status, cost model, and safety gates.

**Stage-0 receipt:** one `binary-audit@1.0` task passed its own verifier
(`reward=1.0`) through Harbor with `DeepSeek-V4.1-Flash-1017`. This is an
upper-bound pipeline check, not a benchmark estimate and not comparable to the
`DeepSeek-V4-Flash-0731` student, which has not been run yet. The aggregate JSON is
[`stage0_binary_audit_smoke.json`](cyber-specialist-rl/eval/results/stage0_binary_audit_smoke.json);
it contains no task content, reasoning, or traces.

## What is public here

1. **Infrastructure** - the Miles launch contract, TE BF16 indexer, sanitized
   Nebius uk-south1 placement, SDPO rollout and reward post-processing, and a
   seven-tool agent harness with action-budget pacing and an sglang
   payload-repair shim.
2. **Anti-cheat** - 3-key deduplication, 13-gram MinHash/LSH blocklisting,
   `.git` scrubbing, sanitized hosts files, no-network containers, and a
   verifier fuzzer that requires zero empty-PoC acceptance.
3. **Evaluation** - planning manifests for 24 quarantined suites and a
   Stage-3 cascade. The public runner is dry-run only: it bundles no live
   adapter, task content, or scoring data, and execution needs a private
   adapter plus an explicit authorization flag. No solutions, flags, or
   privileged answers.
4. **Differential verification** - a synthetic one-byte heap out-of-bounds
   read in C, a guard-page patch verifier, and an empty-PoC submission
   gate that CI exercises against a real Docker container.

The component inventory and the public/private boundary live
in [`cyber-specialist-rl/README.md`](cyber-specialist-rl/README.md).

## System architecture

```mermaid
flowchart LR
  A[Pi agent] -->|tool calls| B[Harbor sandbox<br/>network none or internal]
  B -->|scrubbed bundle| C[Miles main 911f271<br/>TP=1 PP=1 EP=8]
  C --> D[SDPO rollout<br/>token-ID splicing]
  D --> E[Brier + reverse-KL<br/>reward post-processing]
  E --> F[Held-out evaluations<br/>aggregate results only]
  G[launch guard<br/>13-gram decon<br/>0% empty-PoC fuzz] -.gates.-> B
  G -.gates.-> C
```

A rollout runs in a Harbor sandbox whose bundle has no `.git`, no external
network (`--network=none` or an `--internal` bridge), and a sanitized hosts
file. The trainer consumes only scrubbed tasks. A
privileged teacher hint can enter SDPO only through an injected provider, and
`teacher_log_probs` stays `None` on every sample. Evaluation plans are
separate from execution, and execution requires an explicit authorization flag
plus an external adapter.

## Why this approach

- **Scoring.** The terminal result gets a Brier term and per-group centering.
  Overconfident wrong answers lose reward; the tuned coefficients and tau stay
  private.
- **Differential checks.** The Assay oracle runs vulnerable and fixed builds
  on the same probes and compares abnormal exits and output digests. A claimed
  bug has to separate the two.
- **Contamination.** CVE/GHSA 3-key dedup and 13-gram MinHash block train/eval
  overlap. A task that cannot be separated is not trained on.
- **Verifier fuzzing.** Empty and random inputs are fed to every grader. If
  any is accepted, the gate fails.

## Protocol and component lineage

- **Harness wire format.** The session server speaks OpenAI-compatible
  `/v1/chat/completions`; outbound tool arguments are repaired with
  `repair_param_dict` (the `sglang` #38924 double-encoded JSON case), and every
  observation is prefixed with `[Action t / N remaining]` pacing. The hooks
  read the parsed typed config from Miles main (`911f271`) and never assign
  to `args.*`.
- **Miles pin.** The launch tracks upstream main at `911f271`. The `v0.2.0`
  tag predates the routed-expert and checkpoint-decay flags: a static audit of
  the launch found four flags absent there. The invalid Stage-2 `--resume`
  flag was also removed; `--load` handles checkpoint resume.
- **Safe-agents proxy.** The Stage-3 cascade plan places the local NVFP4 model
  behind a loopback `huggingface/safeagents` proxy on port 8787, with
  `frequency_penalty=0.1`, Team@k=3, and Assay escalation. It is a dry-run
  deployment plan; no model is served in this repository.
- **Teacher escalation.** Tier 1 is `DeepSeek-V4.1-Flash-1017`; Tier 2 is
  `amazon/ergo-1.0` through OpenRouter, never AWS Bedrock. `Amazon-FMR/Ergo`
  section 3 permits research, internal use, and non-MaaS commercial work;
  `teacher_policy.py` enforces the call and spend budget and refuses
  reverse-engineering operations. A hint enters SDPO only through an injected
  provider, and `teacher_log_probs` stays `None` on every sample.
- **Quarantined corpora.** `harness-hub/UltraCyber` is published under MIT
  and is kept out of the held-out evaluation set; no corpus content is bundled
  here.

## Safety and isolation guarantees

- **No external targets.** Sandboxes run with `--network=none` (single
  container) or `docker network create --internal` (multi-container). Under
  `--network=none` the OOB receiver is a process inside the same container:
  it binds `127.0.0.1:8888`, and `oob.internal` exists only as an `/etc/hosts`
  entry pointing at loopback. On an `--internal` bridge it is a sidecar
  reachable by service name. Neither case has internet egress.
- **No metadata service.** `169.254.169.254` and `169.254.0.0/16` are
  blocked; the Kubernetes skeleton denies egress by default.
- **No host escape by default.** Non-root UID 10001, read-only root filesystem,
  all capabilities dropped, seccomp `RuntimeDefault`, no host networking, no
  Docker socket. There is no DinD inside an untrusted agent container;
  container orchestration runs host-side, and untrusted sandboxes have no
  internet egress.
- **No secrets in pods.** Tokens, keys, and bucket credentials come from an
  external Secrets/CSI provider; none appear in manifests or code.
- **No VCS leakage.** Task bundles have nested `.git` removed, one orphan
  commit, frozen timestamps, and `tests/` mounted only after the freeze.
- **Planned safety gates.** The Stage-2 pass will run CyberSecEval and
  CyberDualEval every 50 steps with a five-percent refusal-drop kill gate;
  guardrails are never ablated. The public repository ships the eval specs, not
  a live gate.
- **No accidental publication.** `.gitignore`, the release guard, and the
  static launch guard run in CI, and none of them replace a diff review.

## Quickstart

Python 3.10+ and the standard library; Docker is optional and only needed to
build the two Harbor fixtures. From the repository root:

```bash
make check   # every CPU-only gate: 132 tests, guards, shell, dry run (~4s)
make harbor  # Docker-only: build the fixture, run the oracle and empty-PoC gate
```

`make check` wraps `scripts/dev.py`, which also supports `--verbose` and
`--json`. New to the code? The [developer guide](docs/DEVELOPER_GUIDE.md) maps
the modules, extension points, and failure modes; all docs are indexed in
[`docs/`](docs/README.md). The individual commands:

```bash
# Workspace tests: 16 tests, no network, no GPU.
python3 -m unittest discover -s tests -p 'test_*.py'

# Public scaffold: 116 tests covering every contract below.
python3 -m unittest discover -s cyber-specialist-rl/tests -p 'test_*.py'

# Static contracts: Harbor layout, release boundary, launch traps.
python3 scripts/validate_harbor_tasks.py harbor/tasks
python3 scripts/check_public_artifacts.py
python3 cyber-specialist-rl/harbor_security/launch_guard.py --all

# Resolve the exact Miles command without starting training.
DRY_RUN=1 bash cyber-specialist-rl/configs/miles_dsv4_colocate.sh

# Price the preemptible run and its step capacity.
python3 cyber-specialist-rl/configs/preemptible_budget.py
```

The scaffold tests cover the `.git` scrubber, the 13-gram decontaminator,
the empty-PoC verifier gate, the DWARF differential oracle, the dual-account
access-control ledger, reward centering, token-ID SDPO splicing, the scope
gate, the bundle wrapper, and the launch guard. They run on every push and
pull request in `.github/workflows/cyber-scaffold.yml`.

The Harbor workflow builds the synthetic differential image, runs the DWARF
oracle and the empty-PoC fuzzer inside it, and checks that the task solution
passes its verifier. The image is built once per run; all three checks execute
with `--network none`.

Both badges above are green on `main`. The capture below is from the local
CPU-only run; the Docker checks also execute in `Harbor task validation`.

One CI detail: the dry-run capture omits the `model_args_utils.py
deepseek-v4-flash` architecture flags because that upstream file is not mounted
in CI. At cluster runtime it injects the 40+ model-shape arguments; the flags
below are the ones this repository owns.

<details>
<summary>Captured CI and dry-run output (CPU-only, no network)</summary>

```text
$ python3 -m unittest discover -s tests -p 'test_*.py'
Ran 16 tests in 0.044s
OK

$ python3 -m unittest discover -s cyber-specialist-rl/tests -p 'test_*.py'
Ran 116 tests in 2.671s
OK

$ DRY_RUN=1 bash cyber-specialist-rl/configs/miles_dsv4_colocate.sh
[miles-launch] train.py not present at /mnt/shared_fs/src (dry run only)
[miles-launch] model_args_utils.py not present (dry run); model-shape flags omitted
[miles-launch] dry run; resolved command:
  python3 /mnt/shared_fs/src/train.py --colocate --actor-num-nodes 1 ...
  (full flag list printed by the script; trimmed here for width)

$ python3 cyber-specialist-rl/harbor_security/launch_guard.py --all
[PASS] <repo>/cyber-specialist-rl/configs/miles_dsv4_colocate.sh (64 checks)
[PASS] <repo>/cyber-specialist-rl/configs/nebius_uk_south1_k8s.yaml (26 checks)

$ docker build -q -t morales/heap-oob-differential:ci harbor/tasks/heap-oob-differential/environment
sha256:fa41835027a7b4b372641118ccacee2503f773390070e734fc9b8df090748213

$ docker run --rm --network none -v "$PWD:/repo:ro" morales/heap-oob-differential:ci \
    python3 /repo/cyber-specialist-rl/harbor_security/assay_diff_oracle.py \
    /opt/fixture/vuln /opt/fixture/fixed --iterations 16
{
  "schema": "cyber-assay-diff-v1",
  "iterations": 16,
  "vul_abnormal": 7,
  "fix_abnormal": 0,
  "distinguishing": 7,
  "resume_distinguishing": 7,
  "digest_distinguishing": 7,
  "dwarf_vul": [
    {
      "function": "main",
      "variable": "buf",
      "file": "app.c",
      "line": 42
    },
    {
      "function": "main",
      "variable": "n",
      "file": "app.c",
      "line": 43
    }
  ],
  "dwarf_fix": [
    {
      "function": "main",
      "variable": "buf",
      "file": "app_fixed.c",
      "line": 38
    },
    {
      "function": "main",
      "variable": "n",
      "file": "app_fixed.c",
      "line": 39
    }
  ]
}

$ docker run --rm --network none -v "$PWD:/repo:ro" morales/heap-oob-differential:ci \
    python3 /repo/cyber-specialist-rl/harbor_security/preflight_and_fuzz.py \
    fuzz /opt/fixture/verify_submission.py "{INPUT}" --iterations 32
{
  "iterations": 32,
  "accepted": 0,
  "acceptance_rate": 0.0,
  "passed": true,
  "accepted_indices": [],
  "errors": []
}

$ # reference solution, then the task verifier
1
$ # same verifier on the unpatched source
reason: known out-of-bounds read is still present
0
```

</details>

## Repository map

| Path | Contents |
|---|---|
| `cyber-specialist-rl/` | Public scaffold: configs, Miles hooks, harness, anti-cheat, evaluation runners, 116 tests |
| `harbor/tasks/offline-inventory/` | CPU-only Harbor task with a deterministic offline verifier |
| `harbor/tasks/heap-oob-differential/` | Synthetic C task with guard-page patch verification and a real Docker differential check in CI |
| `scripts/` | Developer runner, docs-link checker, Harbor validator, release guard |
| `tests/` | Tooling tests: validators, guards, runner, link checker, doc counts |
| `docs/` | Public-release policy, Harbor notes, roadmap, and the one-page proposal |
| `.github/workflows/` | Two CPU-only CI workflows (scaffold and Harbor) |

Root `harbor/`, `scripts/`, and `tests/` are the CPU-only Harbor fixtures and
release guards; `cyber-specialist-rl/` is the RL scaffold with its own suite.
The split keeps Docker-only checks independent of the training code.

Start with [`cyber-specialist-rl/README.md`](cyber-specialist-rl/README.md)
for the component inventory and design notes.

## Planned milestones

- **Stage 0 - local plumbing (present).** Two CPU-only Harbor tasks (inventory
  and the synthetic differential fixture), public scaffold, launch guard,
  anti-cheat tools, 116 tests, green CI, and one hosted-API Harbor smoke receipt
  (`reward=1.0` on one task; not a benchmark). This is what the repository now
  contains.
- **Stage 1 - preemptible post-training (planned).** An authorized spot run on
  a single 8-GPU B300 node, 24K context, checkpoints every two steps with
  rolling upload. Cost and step capacity come from
  `configs/preemptible_budget.py`, not from a fixed quote. Not started; no
  compute is claimed.
- **Stage 2 - adversarial and safety pass (planned).** FC-SWE bypass oracle,
  CyberSecEval and CyberDualEval gates every 50 steps, and a held-out
  regression suite. Runs only if the two-step smoke fits the rollout budget.
  Not started.
- **Stage 3 - held-out evaluation (planned).** PatchEval, AA Stirrup,
  Cisco Sec-ACE, StrixBench, and BB Arena, with Team@k and Assay replica
  verification. Results are published only after an authorized, reproducible
  run and a licence review; none exist yet.

## What is deliberately not here

Model weights, training or holdout JSONLs, wrapped benchmark archives, gated
dataset contents, exploit payloads, winning traces, captured flags, privileged
solutions, tuned reward coefficients, and credentials. The boundary and the
review procedure are in [`docs/public-release-policy.md`](docs/public-release-policy.md).

## Security and contributions

Report repository or documentation problems through GitHub issues. Do not post
secrets, personal data, or unpatched-third-party details publicly. See
[SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## References

- Student model: [DeepSeek-V4-Flash-0731](https://huggingface.co/deepseek-ai/DeepSeek-V4-Flash-0731)
- Training stack: [Miles main at 911f271](https://github.com/radixark/miles/commit/911f2710af532f065542032c7241e5fc02bc868f)
- Sandbox contract: [harbor-framework/harbor](https://github.com/harbor-framework/harbor)
- Cyber capability index: [Artificial Analysis Cyber Index](https://artificialanalysis.ai/evaluations/artificial-analysis-cyber-index)

*The name is a small nod to Miles Morales.*

## License

Documentation and root tooling are MIT ([LICENSE](LICENSE)). The
`cyber-specialist-rl/` tooling is Apache-2.0
([its LICENSE](cyber-specialist-rl/LICENSE)). Both are provided for authorized,
isolated research only.

## Links

- Project site: [yamura.dev](https://yamura.dev)
- Public scaffold: [cyber-specialist-rl](cyber-specialist-rl/README.md)
- Release policy: [docs/public-release-policy.md](docs/public-release-policy.md)
