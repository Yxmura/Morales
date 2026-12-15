# Reusing Morales in your project

Morales is a reusable, stdlib-only toolkit for RL training of AI agents
with executable verifiers. The Morales training run (DeepSeek-V4-Flash-0731
on Miles) is one consumer; the primitives below are project-agnostic.

## Install

```bash
pip install .                      # core: stdlib only, Python 3.11+
pip install ".[torch]"             # optional: torch-backed loss path
pip install git+https://github.com/Yxmura/Morales
```

## Reusable surface

| Import | What you get |
|---|---|
| `morales.get_category`, `morales.plan_totals` | Task-category registry (network mode, tools, budget per category). Build your own with `CategorySpec`. |
| `morales.compute_r_total`, `morales.RewardConfig`, `morales.pprs_brier_post_process` | Neutral-default reward law: Brier + group-relative centering, StageGate-RSI linked verification, PreVision, ForkDPO, Re:Max modes, ETRO/SP-OPD masking. Tune coefficients via config/env — shipped defaults are neutral. |
| `morales.trace.convert_with_echo_masks` | Miles `--custom-convert-samples-to-train-data-path`: echo-observation masks, action-fork weights, RLTL;DR insight masks on top of the standard Miles train-data dict. |
| `morales.trace.up_echo_loss` | Miles `--loss-type custom_loss`: UP-GRPO (unclipped positive branch, clipped negative, MIS/rs-veto) + ECHO + RLTL;DR CE terms, explicit `echo_loss` metric. Torch tensors when torch is installed, plain lists otherwise. |
| `trainer.*`, `pi_harness.*` | The scaffold implementations (rollout splicing, Harbor agent bridge, BudgetMix, scope guards, lean training tools) under the same import paths the launch script uses. `rl.data`/`rl.loss` remain as back-compat shims for Miles hook paths. |
| `morales.cvss4` | CVSS v4.0 base scoring from the specification tables. |

Runnable tour: [`examples/quickstart.py`](../examples/quickstart.py) —
`python3 examples/quickstart.py` needs no GPU, network, or torch.

## Adapting to your stack

- **Your tasks:** one `CategorySpec` per task family (tools, network mode,
  action budget, milestone weights), or reuse the shipped registry.
- **Your verifier:** emit the reward-record fields the contract reads
  (`R_term` tier or `stage_gate_pair` + hypothesis card, `y_gt`, `p`,
  semantic `s_T` signals) — see `morales.rl_contract.rewards`.
- **Your rollout:** samples should carry tokens plus, for trace masks,
  either `segments`/`offset_mapping` or a `metadata.transcript`
  (`morales.trace.data.attach_trace` builds segments from transcript
  events). Text-only alignment fails safe to zero masks.
- **Your trainer:** point Miles at `--custom-loss-function-path
  morales.trace.loss.up_echo_loss` (or the `rl.loss` shim) and
  `--custom-convert-samples-to-train-data-path
  morales.trace.data.convert_with_echo_masks`.

## Boundaries that stay

Public Morales contains no weights, datasets, traces, or tuned reward
constants; bring your own tasks, verifier, model, and training data.
Everything here runs offline by default and gates in `make check` need
only Python 3.11+.
