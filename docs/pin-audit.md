# Miles pin audit

The launch script pins `radixark/miles` at `911f271`. This note records what
was checked against that exact commit, so a reviewer does not have to trust the
pin on faith.

Checked on 2026-12-06 through the public GitHub API:

```text
sha     911f2710af532f065542032c7241e5fc02bc868f
date    2026-12-05T16:56:39Z
subject ci(k8s): home five megatron 8-GPU tests on the Kubernetes stage (#5163)
```

| Launch flag | Where `911f271` defines or accepts it |
|---|---|
| `--use-session-server v2` | `docs/user-guide/cli-reference.md` lists `v1`/`v2`; validation rejects unknown values |
| `--session-server-port` | CLI reference: first port for standalone session servers |
| `--keep-checkpoint-every` | CLI reference: checkpoint decay, must be a multiple of `--save-interval` |
| `--keep-recent-checkpoints` | CLI reference: set together with `--keep-checkpoint-every` |
| `--routed-expert-qat` | `miles/utils/arguments.py` validates it and rejects non-Megatron backends |
| `--rollout-routed-expert-format` | same validation block, including packed-sample constraints |
| `--dsv4-impl megatron` | `miles_plugins/models/deepseek_v4/arguments.py` resolves it and enforces TP=1 |
| `--qkv-format thd` | `miles/utils/arguments.py` checks packed-sample and indexer-replay constraints |
| `--use-dynamic-global-batch-size` | validated against `--use-dynamic-batch-size` and indep-DP |
| `--no-save-optim` | handled in the argument normalization list |

The local launch script passes all of these, uses dotted hook paths only
(`my_cyber.hooks.async_upload_to_s3`, `my_cyber.harbor_agent.run`,
`my_cyber.rollout.SDPOHarborRolloutFn`), and keeps `sample.teacher_log_probs`
`None`; the SDPO signal travels as `metadata["sdpo_teacher_log_probs"]`.

## What this does not prove

- No end-to-end launch was executed. This is a static audit against the pinned
  commit, not a successful run.
- Ancestry of a specific upstream PR is not established here; the pin is later
  than the flags it uses, and the flags are present at the pin.
- Cluster quotas, spot availability, and the training result remain untested.

Re-run the checks with:

```bash
gh api repos/radixark/miles/commits/911f271 --jq '.commit.author.date'
gh api "repos/radixark/miles/contents/miles/utils/arguments.py?ref=911f271" \
  -H "Accept: application/vnd.github.raw" | grep -nE 'session_server|routed_expert_qat|qkv_format'
```
