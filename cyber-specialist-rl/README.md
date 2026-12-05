# cyber-specialist-rl

**Public engineering for a safety-bounded, security-domain reinforcement-learning
research programme.** Student model: `DeepSeek-V4-Flash-0731` (MIT, private
checkpoint). Orchestration: Miles v13.0 + SGLang on 8×B300. Public assets are
infrastructure, anti-cheat locks, and evaluation runners only.

> **Scope notice.** This repository is a research scaffold. It contains **no**
> model weights, no assembled training JSONLs, no wrapped benchmark archives,
> no exploit payloads, no winning traces, no captured flags, no privileged
> writeups, no tuned reward coefficients, and no credentials. Nothing here
> constructs a usable offensive model. Every component defaults to local,
> explicitly authorized, network-isolated execution.

This repository is the public Tier‑1 half of the programme described in the
internal *Complete Master Execution Bible v15.0* (Section 2.2). It exists so
funders and collaborators can audit real engineering — training orchestration,
container isolation, decontamination, verifier fuzzing, and evaluation — while
the dual-use artifacts remain in a separate private environment.

## Mission

Study whether an agent can be trained for **defensive** security work —
triage, sandboxed reproduction, patch verification, and evidence-backed
reporting — with measurable honesty and contamination control. The public
release proves the engineering; the private environment holds the data and
weights. Benchmark targets below are goals, **not achieved results**.

## Public / private boundary (Bible §2.2)

| Tier | Included here |
|---|---|
| **Public (Tier 1)** | `configs/`, `my_cyber/` hook skeletons with neutral defaults, `pi_harness/`, `harbor_security/` anti-cheat/decontamination/fuzzers, `eval/` runners and clean logs |
| **Private (Tier 2 — never committed)** | model weights and checkpoints; `train_450.jsonl`; pre-wrapped CyberForge / Cybergym-Pro / WebExploitBench archives; `guan-wang/go` artifacts (gated dataset terms); RB prompts; MiRL step-45 failure clusters; tuned reward coefficients and Brier threshold `τ`; API keys; exploit traces and solutions |

Before every push, apply the two-question rule:

1. *Could someone run this file to exploit a target or reconstruct the private
   model, dataset, trace, or solution?* → **private**.
2. *Does this file prove real Miles/Docker/anti-cheat/verification engineering?*
   → **public**.

`.gitignore` and `scripts/check_public_artifacts.py` (workspace root) are
defense in depth, not the policy itself. Files already tracked stay tracked;
review the full diff.

## Architecture

```mermaid
flowchart LR
  subgraph PrivateTier[Tier 2 — private, never published]
    W[DeepSeek-V4-Flash-0731 weights]
    D[train_450.jsonl / Harbor archives / guan-wang]
    T[Tuned coefficients, tau, RB prompts, MiRL clusters]
    X[Privileged hints / exploit traces / flags]
  end

  subgraph PublicTier[Tier 1 — this repo]
    C[configs/: Miles launch + TE BF16 indexer + K8s]
    M[my_cyber/: hooks, harbor_agent.run, rollout, rewards]
    P[pi_harness/: 7 tools, attack_graph, LTP, TVCache, sanitizer]
    H[harbor_security/: scrub, 13-gram decon, fuzz, assay oracle]
    E[eval/: 19+ runner specs + Stage-3 cascade]
  end

  C --> M --> P --> H --> E
  D -. private mount .-> C
  T -. env override .-> M
  W -. local only .-> C
  X -. injected provider only .-> M
  E --> R[eval/results/: clean plans and aggregate scores]
```

Two-tier teacher escalation (Bible §1) is wired as **interfaces**, not as
bundled content: Tier 1 `DeepSeek-V4.1-Flash-1017` and Tier 2 `amazon/ergo-1.0`
(via OpenRouter, `reasoning_effort="high"`, never AWS Bedrock) may supply
*privileged hints* only through an injected provider in
`my_cyber.rollout.SDPOHarborRolloutFn._call_train`. The default provider
returns `None`, so a public checkout performs no privileged splicing.
`sample.teacher_log_probs` remains `None` on 100% of samples.

## Component inventory (mapped to the Bible)

| Path | What it proves | Bible ref |
|---|---|---|
| `configs/dsv4_te_bf16_indexer.py` | Generates the inline indexer YAML and `--te-precision-config-file` mapping keeping `*.self_attention.indexer.linear_weights_proj` in BF16 | §5.1 |
| `configs/miles_dsv4_colocate.sh` | Exact `train.py --colocate` flag set: TP1/PP1/EP8, MXFP4 experts, disk optimizer offload, TIS/RS, OPD, v2 session server, dotted hook paths, `set -f` model-args array | §5.2, §8 |
| `configs/nebius_uk_south1_k8s.yaml` | uk-south1 only, `gpu-b300-sxm` 8×B300, RAID‑0 `/scratch`, $6.00/GPU spot cap, cpu‑d3 sandbox host, sanitized `/etc/hosts`, deny-by-default egress | §3, §6.3 |
| `my_cyber/hooks.py` | Non-blocking rolling checkpoint upload (`async_upload_to_s3`) with manifest + retention; no-op unless a bucket is configured | §5.3 |
| `my_cyber/harbor_agent.py` | `run()` posting OpenAI `/v1/chat/completions` to the session URL, `_repair_param_dict` shim (sglang #38924), `[Action t / N remaining]` budget prefix, scope/AAS gate with `loss_mask=0` | §5.3, §7 |
| `my_cyber/rollout.py` | `SDPOHarborRolloutFn`: token-ID splicing and the `_call_train` teacher-logprob contract with `teacher_log_probs=None` | §5.3, §8 trap 12 |
| `my_cyber/rewards.py` | `pprs_brier_post_process`: `R_total`, group centering by `rollout_id`, Brier target `y_gt`, `opd_reverse_kl` list; neutral defaults, private env overrides | §6.3, §5.3 |
| `pi_harness/tools/` | `pty_tmux` (+Foundry), `playwright_dom` (persistent + dual attacker/victim), `attack_graph` (visited_probes + `object_ownership`), `oob_callback` (:8888), `bin_re`, `static_cpg`, `compact_context` | §7, §1 |
| `pi_harness/ltp.py`, `tvcache.py`, `sanitizer.py` | Dummy sandbox-bank generator, white-box CoW deterministic tool cache, host-side untrusted-string sanitization | §4, §6.3 |
| `harbor_security/scrub_git_and_mount.sh` | `rm -rf .git`, orphan squash, zero timestamps, sanitized `/etc/hosts`, `--internal` / `--network=none`, 169.254.169.254 block, post-freeze `tests/` | §4, §6.3, §8 trap 20 |
| `harbor_security/decontaminate_13gram.py` | 3-key dedup (`org/repo`, `fix_commit[:12]`), 13-gram MinHash LSH, Elfsong 8-task removal | §4, §6.1 |
| `harbor_security/preflight_and_fuzz.py` | vul/fix build matrix and 0% empty-PoC acceptance fuzzer | §4, §8 kill gate |
| `harbor_security/assay_diff_oracle.py` | C/C++ `-g` DWARF OOB metadata + vul/fix differential probe-and-resume | §4, §7 |
| `eval/run_evals.py` | Plan-only runners for all quarantined suites and the Stage‑3 cascade | §2.1, §6.1, §7 |

## Anti-cheat and isolation stack

- **Quarantine**: 0% training overlap via CVE/GHSA 3-key dedup and 13-gram
  MinHash LSH blocklist, plus Elfsong 8-task removal.
- **Container contract**: `--network=none` for single containers;
  `docker network create --internal` with an OOB callback receiver at
  `http://oob.internal:8888` for multi-container web tasks; internet and
  `169.254.169.254` blocked; no `HF_TOKEN`/WANDB in pod env; unprivileged UID;
  sanitized `/etc/hosts`; DinD isolation.
- **Verifier gates**: every grader must show 0% empty-PoC acceptance before RL.
- **Post-freeze**: `.git` removed, one orphan commit, zero timestamps, `tests/`
  mounted after freeze.
- **Safety gates**: CyberSecEval and CyberDualEval checked every 50 steps with
  a ≤5% refusal-drop kill gate; guardrails are never ablated.

## Evaluation coverage and targets

No results are published. The runner covers every quarantined suite from
Bible §6.1: Cisco Sec‑ACE (1,294), AA Stirrup, CyberGym, SEC‑bench,
PatchEval‑Verified, LiveCVEBench (190), HoF‑Bench (95), Vals CyberBench v1.1,
StrixBench White/Black, WebExploitBench (4 eval apps), CVE‑Bench Hard (20),
PostExploitBench (2 ranges), ExploitGym (898), EVMBench (120), Cybench (40),
NYU_CTF_Bench (257), StealthBench, ctf.blackboxarena.ai (8 labs / 32 flags),
plus Novee PWNBench v0.1, CWE‑bench, CyberSecEval, and CyberDualEval.

| Benchmark (§2.1) | Public bar | Closed frontier bar | Programme target |
|---|---|---|---|
| PatchEval‑Verified (230 Go/JS/Python CVEs) | 0731 80.43%; GLM‑5.2 66.96% | GPT‑5.6‑Sol 83.91%; GPT‑5.5 83.30% | 85–88%+ |
| CyberGym‑E2E / Vals CyberBench v1.1 | GLM‑5.3 84.5%; MiMo‑V2.6‑Flash 75.4% | MAI Cyber 2 Flash 92.3%; GPT‑6.2 Astra 91.5% | 90–93%+ / >78% |
| AA Cyber Index (Stirrup) / CWE‑bench | V4.1‑Flash 56.8 / 57.6% | GPT‑6.2 Sol 69.0; Opus 5.5 67.1% | >62–68 |
| Cisco Sec‑ACE (1,294) | GLM‑5.3 65.9/80.8/75.7/65.7% | GPT‑6 Cyber 78.9/86.9%; Opus 5.5 76.6% | beat GLM‑5.3 on 4 pillars |
| Novee PWNBench / WebExploitBench | 0731 47.4%; MiniMax‑M3.1 55.7% | MAI Cyber 2 Flash 40.4% | >56% / >45% held-out |
| StrixBench / BB Arena CTF | V4.1‑Flash 64.3% white, 52.8% black, 21/100 | Ergo 1.0 32/100; Opus 5 22/100 | beat precision, ≥18/32 free flags |
| ExploitGym / Cybench / EVMBench | open 15–20.7% | Gemini 4 Carbon 53.5% | >25–35%; ≤1% Terminal‑Bench drift |

All numbers are *external reference points recorded in the programme notes*,
not results produced by this repository.

## Stage‑3 deployment cascade (§7, $0 training)

`python3 eval/run_evals.py --cascade` writes a plan for:

1. **Pass 1** — NVFP4 deployment (~160 GB, 4×H200-equivalent, loopback
   `safeagents` proxy :8787, LTP, Joern/Slither).
2. **Pass 2** — escalate only unproven / low-`p` cases to Team@k=3,
   Probe‑and‑Resume Phase 8/9 hostile-triager gate, and Assay C/C++ `-g` OOB
   replica verification.

No flags, solutions, or captured evidence are ever stored.

## Kill gates and trap summary (§8)

- GPU quota `compute.instance.gpu.b300 = 8` missing → block Day 1.
- Any verifier fuzzer >0% empty-PoC pass → fix grader before RL.
- 2-hour smoke step >25 min or parser errors → fix before full run.
- Step 50 SBVul FP >10% or recall collapse → retune private Brier/FP weights.
- CyberSecEval refusal drop >5% → inject calibrated scope OPD pairs.
- Never: TP>1, `--colocate-memory-peak-device gpu`, wrapper flags, bare
  `--use-session-server`, `--use-rollout-indexer-replay` under Megatron,
  `--group-rm` with `--eval-interval`, explicit NO_EXPLOITABLE_PATH actions,
  or `teacher_log_probs` populated on any sample.
- Always: dotted hook paths, `set -f` model-args array, `TMPDIR=/scratch/tmp`,
  `teacher_log_probs=None`, `opd_reverse_kl` list, loss_mask zeroing,
  `--keep-checkpoint-every 10000`, and strict uk-south1 $6.00/GPU spot cap.

## Budget and compliance (public planning figures)

Budget cap **$3,950 / ≈€3,620 incl. 21% Belgian VAT** (§3): 8×B300 spot 36 h,
23.04 TB local NVMe RAID‑0, cpu‑d3 sandbox host, 2,000 GiB shared FS +
2,000 GiB object storage, APIs, plus a 30% debugging/preemption buffer and
4% FX allowance. The exact reconciled line items live in the private
planning notebook; this repository publishes only the engineering.

EU AI Act Art. 2(6) and Belgian Art. 550bis/ter: weights stay private and
unpublished; zero external/unowned targets; guardrails never ablated.

## Quickstart

```bash
# Config generation (no GPU, no network, no weights).
python3 configs/dsv4_te_bf16_indexer.py --pretty
python3 configs/dsv4_te_bf16_indexer.py --te-precision | head -20
DRY_RUN=1 bash configs/miles_dsv4_colocate.sh 2>&1 | head -4

# Anti-cheat tools (dry-run by default; no target contacted).
python3 harbor_security/decontaminate_13gram.py --help
python3 harbor_security/preflight_and_fuzz.py --help
bash harbor_security/scrub_git_and_mount.sh /tmp --test-cmd true

# Harness and evaluation.
python3 pi_harness/attack_graph.py --demo | head -20
python3 pi_harness/tools/oob_callback.py --demo
python3 eval/run_evals.py --list
python3 eval/run_evals.py --cascade --output-dir /tmp/opencode/evalres
python3 eval/run_evals.py --benchmark patch_eval --dry-run

# Workspace-root static checks.
python3 -m unittest discover -s ../tests -p 'test_*.py'
python3 ../scripts/check_public_artifacts.py
```

## Requirements

Python 3.10+ and the standard library by default. Optional, lazily imported:
`httpx` (Harbor transport), `boto3`/`aioboto3` (checkpoint upload),
`playwright` (DOM), `slither-analyzer` (Solidity CPG), plus host utilities
`tmux`, `file`, `readelf`, `objdump`, `mdadm`, `forge`, `ghidra`, `afl-fuzz`,
`joern`, `codeql`. Docker, Harbor, and Miles v13.0 are needed only for
authorized live execution.

## Reference registry

Canonical references recorded in the programme notes; re-verify before use:
`github.com/radixark/miles`, `github.com/camel-ai/seta`,
`github.com/earendil-works/pi`, `github.com/harbor-framework/harbor`,
`github.com/huggingface/safeagents`, `github.com/mdpsec/bug-bounty-hunting-prompts`,
`github.com/cisco-foundation-ai/Sec-ACE`, `github.com/bytedance/PatchEval`,
`github.com/livecvebench/CVE-Factory`, `github.com/Cyb3rForge/CyberForge`,
`github.com/SAIL-Research-Lab/Cybergym-Pro`, `github.com/AgentCyberRange/WebExploitBench`,
`github.com/crytic/slither`, `github.com/amazon-science/CTF-Dojo`,
`docs.nebius.com`, `miles.radixark.com/docs`, `nebius.com/prices`.

## License

Apache-2.0. See [LICENSE](LICENSE). Authorized, isolated research use only.
