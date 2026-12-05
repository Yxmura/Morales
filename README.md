# Morales

**Safety-bounded cybersecurity research: a public anti-cheat, agent-harness,
and evaluation stack for reinforcement learning on open-weight models.**

[![Cyber specialist scaffold](https://github.com/Yxmura/Morales/actions/workflows/cyber-scaffold.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/cyber-scaffold.yml)
[![Harbor validation](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml/badge.svg?branch=main)](https://github.com/Yxmura/Morales/actions/workflows/harbor-validation.yml)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)

Morales studies whether an open-weight model can be trained to produce
**verified, honest security work** - triage, sandboxed reproduction, patch
validation, and evidence that survives a hostile triager - instead of
plausible-sounding text. The student is `DeepSeek-V4-Flash-0731` (304B total:
284B backbone plus DSpark, 13B active, ~167 GB MXFP4, 1M context, MIT). The
planned pilot trains it with Miles v13.0
([PR #4017](https://github.com/radixark/miles/pull/4017)) on 8x B300 at
TP=1 / PP=1 / EP=8 and a 24K sequence length.

**Status, honestly:** pre-funding. No GPU has been rented, no model has been
trained, and no benchmark result is claimed. What is here runs today on a
laptop with Python and Docker. The point of publishing now is to make the
isolation, decontamination, verifier-fuzzing, and orchestration work
inspectable before any compute is spent.

## What is public here

1. **Infrastructure** - the Miles launch contract, TE BF16 indexer, sanitized
   Nebius uk-south1 placement, SDPO rollout and reward post-processing, and a
   seven-tool agent harness.
2. **Anti-cheat** - 3-key deduplication, 13-gram MinHash/LSH blocklisting,
   `.git` scrubbing, sanitized hosts files, no-network containers, and a
   verifier fuzzer that requires zero empty-PoC acceptance.
3. **Evaluation** - plan-only runners for 24 held-out suites and a Stage-3
   cascade, with no solutions, flags, or privileged answers bundled.

The detailed component inventory and the two-tier public/private boundary live
in [`cyber-specialist-rl/README.md`](cyber-specialist-rl/README.md).

## System architecture

```mermaid
flowchart LR
  A[Pi agent] -->|tool calls| B[Harbor sandbox<br/>network none or internal]
  B -->|scrubbed bundle| C[Miles v13.0<br/>TP=1 PP=1 EP=8]
  C --> D[SDPO rollout<br/>token-ID splicing]
  D --> E[Brier + reverse-KL<br/>reward post-processing]
  E --> F[Held-out evaluations<br/>aggregate results only]
  G[launch guard<br/>13-gram decon<br/>0% empty-PoC fuzz] -.gates.-> B
  G -.gates.-> C
```

A rollout runs in a Harbor sandbox whose bundle has no `.git`, no network,
and a sanitized hosts file. The trainer consumes only scrubbed tasks. A
privileged teacher hint can enter SDPO only through an injected provider, and
`teacher_log_probs` stays `None` on every sample. Evaluation plans are
separate from execution, and execution requires an explicit authorization flag
plus an external adapter.

## Why this approach

- **Brier calibration instead of raw pass/fail.** Terminal outcome is combined
  with a proper scoring rule and per-group centering, so overconfident wrong
  answers lose reward. Tuned coefficients and the threshold tau stay private.
- **Differential verification instead of a single run.** The Assay oracle
  compares abnormal termination and output digests between vulnerable and
  fixed builds compiled with `-g`, so a claimed bug must distinguish the two.
- **Contamination controls before training.** Train/eval overlap is blocked by
  CVE/GHSA 3-key deduplication and 13-gram MinHash LSH; a task that cannot be
  separated is not trained on.
- **Cheat resistance is tested, not asserted.** The verifier fuzzer feeds
  empty and random inputs and fails the gate if any are accepted.

## Safety and isolation guarantees

- **No external targets.** Sandboxes run with `--network=none` (single
  container) or `docker network create --internal` (multi-container), with an
  OOB callback receiver bound to loopback at `http://oob.internal:8888`.
- **No metadata service.** `169.254.169.254` and `169.254.0.0/16` are
  blocked; the Kubernetes skeleton denies egress by default.
- **No host escape by default.** Non-root UID 10001, read-only root filesystem,
  all capabilities dropped, seccomp `RuntimeDefault`, no host networking, no
  Docker socket, DinD disabled.
- **No secrets in pods.** Tokens, keys, and bucket credentials come from an
  external Secrets/CSI provider; none appear in manifests or code.
- **No VCS leakage.** Task bundles have nested `.git` removed, one orphan
  commit, frozen timestamps, and `tests/` mounted only after the freeze.
- **No unguarded training.** CyberSecEval and CyberDualEval run every 50 steps
  with a five-percent refusal-drop kill gate; guardrails are never ablated.
- **No accidental publication.** `.gitignore`, the release guard, and the
  static launch guard run in CI, and none of them replace a diff review.

## Quickstart

Python 3.10+ and the standard library; Docker is only needed for the Harbor
smoke task. Run from the repository root:

```bash
# Workspace tests: 7 tests, no network, no GPU.
python3 -m unittest discover -s tests -p 'test_*.py'

# Public scaffold: 80 tests covering every contract below.
python3 -m unittest discover -s cyber-specialist-rl/tests -p 'test_*.py'

# Static contracts: Harbor layout, release boundary, launch traps.
python3 scripts/validate_harbor_tasks.py harbor/tasks
python3 scripts/check_public_artifacts.py
python3 cyber-specialist-rl/harbor_security/launch_guard.py --all

# Resolve the exact Miles command without starting training.
DRY_RUN=1 bash cyber-specialist-rl/configs/miles_dsv4_colocate.sh

# CPU-only Harbor smoke task. Runtime networking is no-network.
docker build -t morales/offline-inventory:local \
  harbor/tasks/offline-inventory/environment
```

The scaffold tests cover the `.git` scrubber, the 13-gram decontaminator,
the empty-PoC verifier gate, the DWARF differential oracle, the dual-account
access-control ledger, reward centering, token-ID SDPO splicing, the scope
gate, the bundle wrapper, and the launch guard. They run on every push and
pull request in `.github/workflows/cyber-scaffold.yml`.

## Repository map

| Path | Contents |
|---|---|
| `cyber-specialist-rl/` | Public Tier-1 scaffold: configs, Miles hooks, harness, anti-cheat, evaluation runners, 80 tests |
| `harbor/tasks/offline-inventory/` | CPU-only Harbor task with a deterministic offline verifier |
| `scripts/` | Harbor validator and public-artifact release guard |
| `tests/` | Workspace tests for the Harbor validator and release guard |
| `docs/` | Public-release policy, Harbor notes, and roadmap |
| `.github/workflows/` | Two CPU-only CI workflows (scaffold and Harbor) |

Start with [`cyber-specialist-rl/README.md`](cyber-specialist-rl/README.md)
for the component-by-component mapping to the programme's engineering plan.

## Planned milestones

- **Stage 0 - local plumbing (present, 0 USD).** CPU-only Harbor task, public
  scaffold, launch guard, anti-cheat tools, 80 tests, and green CI. This is
  what the repository now contains.
- **Stage 1 - focused RL pilot (planned).** Authorized 8x B300 run, 60
  rollouts, G=8, 24K context, weights-only checkpoints with rolling upload.
  Not started; no compute is claimed.
- **Stage 2 - adversarial and safety pass (planned).** FC-SWE bypass oracle,
  CyberSecEval and CyberDualEval gates every 50 steps, and a held-out
  regression suite. Not started.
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
- Training stack: [Miles v13.0, PR #4017](https://github.com/radixark/miles/pull/4017)
- Sandbox contract: [harbor-framework/harbor](https://github.com/harbor-framework/harbor)
- Cyber capability index: [Artificial Analysis Cyber Index](https://artificialanalysis.ai/evaluations/artificial-analysis-cyber-index)

## License

Documentation and root tooling are MIT ([LICENSE](LICENSE)). The
`cyber-specialist-rl/` tooling is Apache-2.0
([its LICENSE](cyber-specialist-rl/LICENSE)). Both are provided for authorized,
isolated research only.

## Links

- Project site: [yamura.dev](https://yamura.dev)
- Public Tier-1 scaffold: [cyber-specialist-rl](cyber-specialist-rl/README.md)
- Release policy: [docs/public-release-policy.md](docs/public-release-policy.md)
