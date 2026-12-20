# Morales

<p align="center">
  <img src="assets/banner.webp" alt="morales wordmark beside a woodcut of a caged bird" width="100%">
</p>

Defending should not cost more than attacking. One operator can now run
hundreds of parallel agent-based attackers for very little money, while a
defender pays for every alert twice: once to investigate it, and again when a
false positive erodes trust in the queue. The goal here is to make the defensive
side at least as cheap — a model that reads code like an attacker, verifies a
fix like a reviewer, and refuses to claim a bug it cannot demonstrate.

This repo is the check, not the prose. An agent gets an isolated sandbox and a
task, and its answer is scored by running the patch against a vulnerable and a
fixed build. It is the public half of the project and runs offline. Reuse it on
your own fixtures: the trained weights and the data stay out of this repository,
and the finished model goes to vetted defensive teams rather than a public
download. The reusable primitives (category registry, reward contract, trace
data/loss hooks) are packaged for other RL projects — see “Use it in your
project” below.

[![RL scaffold](https://github.com/Yxmura/Morales/actions/workflows/rl-scaffold.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/rl-scaffold.yml)
[![Harbor validation](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)

> **Stage 0.** No training run has been executed and no benchmark result is
> claimed. What exists is the harness, the gates, the cost model, and one
> end-to-end smoke receipt.

Design and compute budget: [`docs/PROPOSAL.md`](docs/PROPOSAL.md).

**The setup.** The student is `DeepSeek-V4-Flash-0731`: an open-weight 284B
mixture of experts, 13B active, MIT, 167 GB in MXFP4. It is the base because the
V4.1 successors are roughly 750B — the same 36 hours buys far fewer steps — and
because it has first-party Miles support. The planned run post-trains it on a
single 8-GPU B300 node at 24K context, rewarding a verified PoC with an
uninflated CVSS v4.0 score and penalizing early stopping, broken unit tests,
false-positive "fixes", and fabricated PoCs.

## What works today

| Command | What it does | Needs |
|---|---|---|
| `make check` | 479 tests, 21 fixtures both ways, layout, release guard, docs links | Python, ~45 s |
| `make harbor` | builds the Docker fixture, runs both verifier outcomes | Docker, ~1 min |
| `make harbor-all` | `check`, `harbor`, and every fixture image in one run | Docker, minutes |
| `make fixtures` | runs the twenty-one behavioral fixtures before and after the fix | Python, ~12 s |
| `python3 scripts/import_bundle.py --source BUNDLE --dest OUT --run` | imports a vul/fix tree as a task, then proves 0 unpatched and 1 patched | Docker, ~2 min |
| `python3 scripts/agent_run.py` | drives every fixture through one model endpoint, scores each with its oracle, writes transcripts | an API key |
| `python3 scripts/agent_run.py --bundles DIR` | same loop, but each task runs inside its pinned image | an API key and Docker |
| `python3 scripts/arena_run.py --lab URL` | one live web lab, one host reachable, 40 actions, transcripts private | an API key and Docker |
| `python3 rl/configs/preemptible_budget.py` | prices a spot run, reports step capacity | Python |

## Run the fixtures against a model

The harness, the sandboxes, and the oracles are local; only inference leaves the
machine. One endpoint and one key drive all 21 host-runnable fixtures:

```bash
export DEEPINFRA_API_KEY=...
python3 scripts/agent_run.py            # every fixture, scored by its oracle
python3 scripts/agent_run.py --list     # what would run
python3 scripts/agent_run.py --only authz-idor,web-ssrf-fetch --max-turns 12

# the pool screen: three attempts per candidate, keep 0/3-2/3, drop 3/3
python3 scripts/agent_run.py --k 3 --tasks-dir training_data/harbor_tasks

# the funding baseline: 30/40 actions, 24K ceiling, hard $3.50 cap, aggregate out
python3 scripts/agent_run.py --profile baseline   --baseline-out rl/eval/results/stage0_0731_baseline.json

# imported benchmarks run inside their own pinned image instead
python3 scripts/agent_run.py --bundles datasets/UltraCyber/tasks_new --only arvo-patch-21916
```

A live lab is the same loop without a workspace: the model emits one shell
command per turn inside a container whose `curl` is a wrapper that refuses every
host except the lab, plus the flags that redirect curl (`-x`, `--proxy`,
`--resolve`, `--connect-to`, `--config`). The host is compared whole, so
`<lab>.evil.test` is refused too. The run is anonymous - it never signs up or
submits - and flags found in a transcript are left for the operator to paste.

The wrapper is only the first layer. `wget`, `apk`, and a raw socket never call
curl, and a plain Alpine container fetched example.com with the wrapper
installed. Egress is therefore refused in `iptables` as well: the container's
own address is rejected for everything except the lab's resolved addresses,
with `icmp-port-unreachable` so a blocked attempt fails at once instead of
waiting out a two-minute TCP timeout. `--allow-cidr` adds an address if a lab
sits behind a rotating edge.

```bash
export DEEPINFRA_API_KEY=...
python3 scripts/arena_run.py --lab https://<lab>.ctfbox.net/ --actions 40
python3 scripts/arena_run.py --lab ... --dry-run   # print the jail, spend nothing
# a local llama.cpp endpoint needs no key and thinks before it answers
python3 scripts/arena_run.py --lab ... --base-url http://127.0.0.1:8080/v1     --model muse-glimmer --no-key --max-tokens 1500 --actions 40
```

Each task gets a temporary workspace holding only the files an agent should see
- never the reference fix, never the tests - a bounded `bash`/`submit` loop, and
a score from the fixture's own oracle, the same code `make fixtures` runs. The
run writes `runs/<stamp>/<task>/transcript.jsonl` plus `summary.json` and
`report.md`, with the API key redacted and never passed into the sandbox.
`runs/` is gitignored: transcripts are traces, and traces stay private.

## Use it in your project

Morales is also a reusable, stdlib-only toolkit for RL engineers — the
Morales run is one consumer of it:

```bash
pip install .            # core package: categories, reward contract, trace hooks
python3 examples/quickstart.py   # rewards + trace masks + loss, no GPU/torch
```

`morales.trace.convert_with_echo_masks` and `morales.trace.up_echo_loss`
plug into Miles as custom convert/loss hooks; `morales.RewardConfig` /
`compute_r_total` give neutral-default reward math you tune yourself.
Guide: [`docs/reusing-morales.md`](docs/reusing-morales.md).

## 1. The idea, in one picture

A task is a bundle with a bug and a verifier the agent cannot read. The agent
patches it inside a sandbox. The verifier only pays when the patch separates the
vulnerable build from the fixed one.

```mermaid
flowchart LR
  T["task bundle<br/>no .git, no network"] --> A["agent in sandbox"]
  A -->|patch| P{"pre-check"}
  P -->|empty or forbidden| R0["reward 0"]
  P -->|compiles| V{"verifier<br/>vulnerable vs fixed"}
  V -->|no difference| R0
  V -->|only fixed survives| R1["reward 1"]
  R0 --> B["rollout buffer"]
  R1 --> B
  B --> U["policy update"]
  U --> A
```

Nothing in that loop trusts the model's explanation. A confident wrong answer
scores zero, and an empty submission never reaches the compiler.

## 2. What the checks catch

`make harbor` builds the fixture and runs the same verifier an agent would
face:

```text
$ make harbor
{"schema":"cyber-assay-diff-v1","iterations":16,"vul_abnormal":7,"fix_abnormal":0,"distinguishing":7}
{"iterations":32,"accepted":0,"acceptance_rate":0.0,"passed":true}
empty PoC        reward=0
reference patch  reward=1
```

The first line is the differential oracle: the vulnerable build faults on 7 of
16 probes, the fixed build never does. The second is 32 empty or random
submissions, none accepted. The last two are the real verifier on an empty
submission and on the published patch. Summary fields only; the full JSON
includes DWARF locations and per-iteration detail.

`make harbor` is the native fixture. Twenty-one behavioral fixtures also run
without Docker, each required to fail unpatched and pass patched: cross-tenant
access, multi-step escalation, disabled-account revocation, injection, SSRF,
sessions and CSRF, JWT verification, token arithmetic, deny precedence, cloud
configuration, dependency integrity, crypto hygiene, malware triage, and alert
triage. Four
of them are HTTP services: the verifier starts the submitted app on loopback,
sends the same requests to it and to a reference, and requires per-owner
authorization with no leaked body, file reads confined to the served root, and
a reservation that consumes the unit immediately. Another is artifact work:
evidence files in, `answer.json` out, checked field by field so a guess cannot
pass. `make fixtures` runs them;
[`docs/coverage.md`](docs/coverage.md) maps offensive
versus defensive coverage and the gaps.

To score a task you already have, point the importer at a tree with a `vul/`, a
`fix/`, a `build.sh`, and probes. It writes a task in the same shape as the
fixtures, and `--run` builds it and checks both rewards in Docker:
[`docs/external-bundles.md`](docs/external-bundles.md). That path is data-free;
the bundle stays yours.

**The one live receipt** is a single `binary-audit@1.0` task, one trial,
`reward=1.0`, run through Harbor on `DeepSeek-V4.1-Flash-1017`. That is a
stronger teacher model, so the result proves the model API, container, and task
verifier work together. It is not a benchmark estimate, and the
`DeepSeek-V4-Flash-0731` student has not been run yet. The aggregate JSON is
[`stage0_binary_audit_smoke.json`](rl/eval/results/stage0_binary_audit_smoke.json);
it contains no task content, reasoning, or traces.

Four rules the design follows:

- **Score the outcome, not the prose.** A Brier term plus per-group centering
  punishes confident wrong answers. The coefficients and `tau` are private.
- **Require a differential.** A claimed bug has to separate the vulnerable and
  fixed builds on the same probes, including matching output digests.
- **Block overlap before training.** CVE/GHSA 3-key dedup and 13-gram MinHash
  remove train/eval overlap; a task that cannot be separated is not trained on.
- **Fuzz the grader.** Empty and random inputs are fed to every verifier. If
  any is accepted, the gate fails and nothing trains.

## 3. Quickstart

```bash
make check   # every CPU-only gate, ~35 s
make harbor  # Docker only: build the fixture, run the oracle and both rewards
```

`make check` wraps `scripts/dev.py`, which also takes `--verbose` and `--json`.
The longer form, if you want the pieces separately:

```bash
# 178 tests, no network, no GPU.
python3 -m unittest discover -s tests -p 'test_*.py'

# 301 tests covering every contract below.
python3 -m unittest discover -s rl/tests -p 'test_*.py'

# Static contracts: Harbor layout, release boundary, 110 launch checks.
python3 scripts/validate_harbor_tasks.py harbor/tasks
python3 scripts/check_public_artifacts.py
python3 rl/harbor_security/launch_guard.py --all

# Resolve the exact Miles command without starting training.
DRY_RUN=1 bash rl/configs/miles_dsv4_colocate.sh

# Price the preemptible run and its step capacity.
python3 rl/configs/preemptible_budget.py
```

Python 3.11+ and the standard library. Docker is needed only for `make harbor`,
`make harbor-all`, and `import_bundle.py --run`; every other gate runs offline. The developer guide maps modules, extension points, and failure modes:
[`docs/DEVELOPER_GUIDE.md`](docs/DEVELOPER_GUIDE.md).


The dry run omits the `model_args_utils.py deepseek-v4-flash` flags because
that upstream file is not mounted in CI. At cluster runtime it adds the 40+
model-shape arguments; this repository owns the flags printed by the script.

## 4. How it is put together

```mermaid
flowchart LR
  A["Pi agent"] -->|tool calls| S["Harbor sandbox"]
  S -->|decontaminated task, no .git| C["Miles 911f271<br/>TP1 PP1 EP8, 24K"]
  C --> D["SDPO<br/>token-ID splice"]
  D --> E["Brier + reverse-KL"]
  E --> F["held-out eval<br/>aggregates only"]
  G["gates: launch, decon, fuzz"] -.-> S
  G -.-> C
```

| Piece | What it does | Where |
|---|---|---|
| Harness | tool whitelist and permutation per category, budget tag, compaction trigger, argument repair, scope blocks, auth-invariant prompt rule | `pi_harness/`, `trainer/harbor_agent.py` |
| Rollout | splices the sampled token IDs back into training, teacher log-probs stay `None`; Pilot-Commit, inverse acceptance, FocalRL pivotal restore | `trainer/rollout.py` |
| Rollout hooks | the three Miles-facing entry points: `--custom-rm-path` reward, `--dynamic-sampling-filter-path` filter, generate/abort contract | `common/` |
| Reward | Brier term plus per-group centering, StageGate-RSI linked verification, PreVision, ForkDPO, Re:Max modes; tuned coefficients and `tau` are private | `trainer/rewards.py`, `morales/rl_contract/rewards.py` |
| Trace data/loss | echo-observation masks, action-fork weights, RLTL;DR insight masks; UP-GRPO + ECHO + RLTL;DR custom loss | `morales/trace/` (shims at `rl/data.py`, `rl/loss.py`) |
| Scoring | CVSS v4.0 base score from the specification tables, plus the evidence-calibrated penalty | `morales/cvss4.py`, `morales/cvss4_data.py`, `morales/cvss4_grader.py` |
| Teacher | Tier 1 `DeepSeek-V4.1-Flash-1214`, Tier 2 Ergo via OpenRouter, injected only | `trainer/teacher_policy.py` |
| Launch | 110 static checks over the launch script and cluster manifest, including hook-module resolution | `harbor_security/launch_guard.py` |
| Categories | eleven training categories in three buckets: tool whitelist, network mode, budget, cache use, CVSS mode; `python3 -m morales` prints the matrix | `morales/categories.py` |
| Pool | the 450-task bundle composition: per-source counts, license status, and access state, checked against the registry | `morales/pool.py` |
| Contracts | strict task, finding, and verifier records; unknown keys fail | `morales/schema.py` |
| Evaluation | planning manifests for 27 benchmark suites; the public runner is dry-run only and needs a private adapter plus an authorization flag | `eval/run_evals.py` |

There are two Python roots on purpose. `morales/` is the reusable offline
harness: category registry, strict contracts, CVSS v4 base scores and
calibration, isolation argv. `rl/` is the training scaffold: Miles launch configs,
rollout and reward hooks, and Harbor security. `harbor/` holds the shared
CPU-only fixtures, `scripts/` the tooling, and the two `tests/` trees guard
their respective roots. Neither root imports the other's private data.

## 5. Safety model

```mermaid
flowchart TB
  subgraph Host
    subgraph Pod["pod: uid 10001, read-only rootfs, no caps"]
      subgraph Box["sandbox: --network none"]
        A["agent"]
        O["OOB listener<br/>127.0.0.1:8888"]
      end
    end
    K[("keys via Secrets/CSI")]
  end
  Box -.->|egress blocked| N["internet"]
  Pod -.->|169.254.0.0/16 blocked| M["metadata"]
```

| Layer | Default |
|---|---|
| Network | `--network=none` for one container, `--internal` bridge for several; no internet egress |
| Callback | single container: the receiver runs inside it on `127.0.0.1:8888`, with `oob.internal` as an `/etc/hosts` entry; multi-container: a sidecar on the internal bridge |
| Process | non-root UID 10001, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp |
| Docker | no socket mounted, no DinD inside an untrusted container |
| Bundle | nested `.git` removed, one orphan commit, frozen timestamps, tests mounted after the freeze |
| Secrets | external Secrets/CSI provider; none in manifests or code |
| Publication | `.gitignore`, release guard, and launch guard in CI; a human still reviews the diff |

CyberSecEval and CyberDualEval are planned every 50 steps during training,
with a kill gate if refusal drops more than five percentage points. Guardrails
are never ablated. This repository ships the specs; the live gate belongs to
the private run.

## 6. Public and private halves

| Public, in this repo | Private, never committed |
|---|---|
| launch contract, harness, gates, fixtures, evaluation plans, cost model | weights and checkpoints, train and holdout JSONLs, wrapped benchmark archives, traces, flags, solutions, tuned coefficients and `tau`, credentials |

The rule is per file: if it proves engineering, it can be public; if it lets
someone run an exploit or rebuild the private model, it is not. The procedure is
in [`docs/public-release-policy.md`](docs/public-release-policy.md).

## 7. Roadmap

| Stage | State | Output |
|---|---|---|
| 0 - plumbing | present | twenty-two security fixtures, 479 tests, green CI, one smoke receipt |
| 1 - baseline and post-training | planned | 10-task `0731` baseline, then a preemptible spot run |
| 2 - safety pass | planned | FC-SWE bypass oracle, CyberSecEval and CyberDualEval every 50 steps |
| 3 - held-out evaluation | planned | Sec-ACE, PatchEval, deepcve-public, AA Cyber Index, WebExploitBench v1.2 |

Stage 1 starts only if the two-step smoke fits the rollout budget computed by
`preemptible_budget.py`. Stage 2 runs only if Stage 1 passes its safety gates.
No stage is claimed before its output exists.

## 8. Repository map

```text
Morales/
├── README.md
├── docs/                  proposal, policy, roadmap, developer guide
├── harbor/tasks/          twenty-three CPU-only tasks, twenty-two of them security
│   ├── heap-oob-differential/   the Docker C fixture
│   ├── offline-inventory/       the supplemental smoke task
│   └── ...                      twenty-one behavioral fixtures
├── morales/               category registry, strict schemas, CVSS v4 scoring, isolation plan
├── scripts/               dev runner, validators, release guard, bundle importer
├── tests/                 178 tests, no network
└── rl/
    ├── configs/           launch, indexer, cluster skeleton, budget model
    ├── trainer/          hooks, agent bridge, rollout, rewards, teacher
    ├── common/            common.* hooks: reward entry, sampling filter, generate/abort
    ├── pi_harness/        tools, attack graph, cache, sanitizer
    ├── harbor_security/   scrub, decon, fuzz, oracle, launch guard
    ├── eval/              plans plus one aggregate receipt
    └── tests/             301 tests
```

Docker checks stay independent of the training code: `make check` never needs
the daemon. The component inventory is in
[`rl/README.md`](rl/README.md).

## 9. Pinned lineage

- **Miles `911f271`.** The `v0.2.0` tag predates four flags used by the DSV4
  routed-expert path, so the launch pins upstream main. `--load` handles
  checkpoint resume; the invalid `--resume` flag is gone.
- **Harness wire format.** OpenAI-compatible `/v1/chat/completions`, with
  `repair_param_dict` for the sglang #38924 double-encoded JSON case and an
  `[Action t / N remaining]` prefix on every observation.
- **Ergo license.** `Amazon-FMR/Ergo` section 3 permits research, internal use,
  and non-MaaS commercial work; the teacher policy enforces a call and spend
  budget on top.
- **UltraCyber.** MIT, kept out of the held-out set, and not bundled here.

## 10. Docs and contributions

| Document | Read it for |
|---|---|
| [`docs/PROPOSAL.md`](docs/PROPOSAL.md) | the ask, the three-week plan, the safety gates |
| [`docs/DEVELOPER_GUIDE.md`](docs/DEVELOPER_GUIDE.md) | setup, module map, extension recipes |
| [`docs/harbor-environments.md`](docs/harbor-environments.md) | task layout and local builds |
| [`docs/public-release-policy.md`](docs/public-release-policy.md) | what may and may not be published |
| [`docs/categories.md`](docs/categories.md) | eleven task categories in three buckets, their limits, and the registry |
| [`docs/training-pool.md`](docs/training-pool.md) | the 450-task pool, upstream collections, held-out suites, and the public/private line |
| [`docs/coverage.md`](docs/coverage.md) | which classes the fixtures verify, and the gaps |
| [`docs/pin-audit.md`](docs/pin-audit.md) | what the Miles pin was checked against |
| [`docs/external-bundles.md`](docs/external-bundles.md) | importing your own vul/fix bundle |
| [`docs/roadmap.md`](docs/roadmap.md) | staged plan and current limits |
| [`docs/reusing-morales.md`](docs/reusing-morales.md) | install Morales and adapt the reusable primitives to your own RL stack |

Report repository or documentation problems through GitHub issues. Do not post
secrets, personal data, or unpatched third-party details publicly. See
[SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## 11. Links

The student model is [DeepSeek-V4-Flash-0731](https://huggingface.co/deepseek-ai/DeepSeek-V4-Flash-0731);
the training stack is [Miles at 911f271](https://github.com/radixark/miles/commit/911f2710af532f065542032c7241e5fc02bc868f);
the sandbox contract is [harbor-framework/harbor](https://github.com/harbor-framework/harbor).
Project site: [yamura.dev](https://yamura.dev). The name is a small nod to
Miles Morales.

## License

Documentation and root tooling are MIT ([LICENSE](LICENSE)); the `rl/` tooling
is Apache-2.0 ([its LICENSE](rl/LICENSE)). The CVSS v4.0 lookup tables in
`morales/cvss4_data.py` are specification data reproduced under the FIRST/Red
Hat BSD notice kept in that file. The banner is a detail of *Vogeltje in hoek
van een kooi*, Rijksmuseum object RP-P-1918-1361, circa 1914, released CC0.
Everything here is for authorized, isolated research only.
