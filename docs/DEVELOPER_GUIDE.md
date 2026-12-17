# Developer guide

This repository is a CPU-only research scaffold: Python 3.11+, the standard
library, bash, and optionally Docker for the Harbor fixtures. There is no
package to install, no build step, and no service to start.

## 60-second start

```bash
git clone https://github.com/Yxmura/Morales.git
cd Morales
python3 --version        # 3.11 or newer
make check               # every CPU-only gate, ~35 seconds
```

Expected tail:

```text
[ok]   tests (scaffold)                      5.38s
[ok]   docs links                            0.07s
[ok]   launch guard                          0.11s
[ok]   miles dry run                         0.07s
[ok]   evaluation planner                    0.07s

15 passed in 35.81s
```

`make check` is `python3 scripts/dev.py check`. It compiles both trees, runs
both test suites, validates the Harbor task layout, the release boundary, the
docs links, and the launch guard, checks shell syntax, resolves the Miles command with
`DRY_RUN=1`, and lists the evaluation planner. Nothing touches the network.

Useful variants:

```bash
python3 scripts/dev.py check --verbose   # captured output for every gate
python3 scripts/dev.py check --json      # machine-readable summary
python3 scripts/dev.py list              # names only
python3 scripts/dev.py doctor            # Python, bash, Docker, PyYAML
```

PyYAML is optional. When it is installed, the launch guard also inspects the
Kubernetes objects structurally; without it that one sub-check is skipped with
a warning, not a failure.

## Hosts

Linux is the CI host and runs every gate natively. macOS is POSIX as well; its
only gap is `readelf` for the DWARF probe, which self-skips. Windows works two
ways, both tested green:

- **WSL** is the closest match to CI and to the container images. Inside the
  WSL shell, run the same commands from this guide.
- **Native Windows** needs Python 3.11+ and Git for Windows, which supplies
  `bash`; GNU make (`scoop install make`) is needed only for the `make` shortcuts,
  and `python scripts/dev.py check` is the same run. The runner resolves `bash`
  to an absolute path:
  a bare `bash` reaches the WSL launcher in `System32` first, which drops the
  environment block and POSIX paths. The HTTP oracles read the app's readiness
  line on a thread rather than with `select`, because Windows cannot poll a
  pipe.

Three probe tests self-skip on native Windows, each with a printed reason: the
two Assay differential probes need POSIX signals and real executables, and the
DWARF probe needs `cc` and `readelf`. They run in the Docker fixtures and in
WSL. No gate reaches the network.

The Docker gates need a running daemon. Under WSL that means starting it once
per boot (`sudo dockerd` in the background) or enabling systemd in
`/etc/wsl.conf` and `sudo systemctl enable --now docker`.

## Layout

| Path | What lives there | Change it when |
|---|---|---|
| `morales/` | Category registry, strict task/finding/verifier contracts, CVSS v4 scoring and calibration, isolation planning | adding a category or changing a tool whitelist |
| `rl/configs/` | Miles launch script, TE BF16 indexer, Nebius K8s and bootstrap, preemptible budget model, Stage-3 cascade | launch flags, placement, quotas, cost and step capacity |
| `rl/trainer/` | Miles integration: agent bridge, rollout, rewards, checkpoint hook, teacher policy | training-loop contracts |
| `rl/common/` | The `common.*` hooks the launch contract names: per-sample reward, infrastructure-failure filter, generate/abort wrapper | the reward entry point, the sampling filter, or rollout failure handling |
| `rl/pi_harness/` | Agent-facing tools: tmux, DOM, binary RE, CPG, compaction, cache, sanitizer | tool behavior and isolation |
| `rl/harbor_security/` | Anti-cheat and verification: scrub, 13-gram decon, fuzz, Assay oracle, launch guard | release safety and verification |
| `rl/eval/` | Benchmark plans and the Stage-3 cascade | evaluation coverage |
| `harbor/tasks/` | Twenty-three synthetic Harbor fixtures: one native, twenty-one behavioral, one smoke | container and oracle contracts |
| `scripts/` | Public release guard, Harbor validator, developer runner, agent runner | repository tooling |
| `tests/` | Workspace tests for the repository tooling | tooling behavior |

The split is deliberate: root `tests/` protects the release process and Docker
fixtures; `rl/tests/` protects the research scaffold. Both must
stay green.

The two Python roots follow the same line. `morales/` is the reusable core -
category registry, strict contracts, CVSS v4 scoring, isolation planning - and
imports nothing from the scaffold. `rl/` is the training
scaffold - Miles launch, rollout and reward hooks, Harbor security - and uses
`morales.schema` and `morales.categories` as a library. Either can be dropped
into another harness without the other.

## Invariants

Every change must preserve these:

1. **Offline by default.** No test, script, or default path opens a socket.
   Docker fixtures run with `--network none`.
2. **Stdlib only.** Do not add a runtime dependency for the scaffold. Optional
   tools such as PyYAML and Docker are detected, never required.
3. **Neutral public defaults.** Reward weights, the Brier threshold, teacher
   prompts, and skill text come from private environment overrides or injected
   providers. Public code keeps inert defaults.
4. **No private artifacts.** Weights, assembled JSONL corpora, exploit traces,
   captured flags, tuned heuristics, and credentials never enter the tree.
   `scripts/check_public_artifacts.py` and `.gitignore` are defense in depth,
   not permission to skip a diff review.
5. **Evidence over assertion.** A behavior change needs a test that fails
   before the change and passes after it.

## Common tasks

### Run one test

```bash
cd rl
python3 -m unittest tests.test_harness -v
```

From the repository root, use discovery with a pattern:

```bash
python3 -m unittest discover -s rl/tests -p 'test_rewards.py' -v
```

### Run the fixtures against an endpoint

`scripts/agent_run.py` is the one-command path from a model endpoint to a scored
fixture run. It needs an OpenAI-compatible `/chat/completions` endpoint and a
key; everything else is local.

```bash
export DEEPINFRA_API_KEY=...                      # or --api-key
python3 scripts/agent_run.py --list               # 21 fixtures, no network
python3 scripts/agent_run.py --dry-run            # resolve endpoint, model, output
python3 scripts/agent_run.py                      # run all 21
python3 scripts/agent_run.py --only jwt-verify --max-turns 8 --keep
python3 scripts/agent_run.py --k 3 --tasks-dir training_data/harbor_tasks
```

`--tasks-dir` points at any directory of Harbor task bundles, which is what
`scripts/prepare_rl_pool.py` writes: quarantine, wrap, then screen. `--k 3` is
that screen - three attempts per candidate, `keep` for 0/3 to 2/3, `drop` for
3/3, because a task the student already solves every time teaches nothing.
`k` multiplies both wall time and tokens, so the ~750-candidate screen costs
about 7.5x the 100-task diagnostic.

What it guarantees:

- The workspace holds only agent-visible files. `app_fixed.py`, `Dockerfile`,
  `verify_submission.py`, and `tests/` are never copied in, so the reference
  answer cannot leak into a transcript.
- The key is read from `DEEPINFRA_API_KEY` / `OPENAI_API_KEY` or `--api-key`,
  stripped from the sandbox environment, and redacted from every transcript
  line, including the model's own tool arguments.
- A failing command returns `ok: false` with its exit code and stderr; a timeout
  says so. Nothing is silently swallowed.
- Each task is scored by the fixture's own oracle before (baseline) and after
  the agent, so a broken fixture shows up as a non-zero baseline.
- Output is `runs/<stamp>/`: per-task `transcript.jsonl` and `result.json`,
  plus `summary.json` and `report.md` with token counts and an estimated cost
  from `--price-in` / `--price-cached` / `--price-out`.

`runs/` is gitignored and listed in the release guard. Treat the transcripts as
private: they contain the model's exploit attempts.

### Bundles that ship a container image

Host fixtures score in pure Python. Imported benchmarks (UltraCyber tarballs,
ARVO patches) are images, so `--bundles` runs those tasks inside their own
pinned container:

```bash
python3 scripts/agent_run.py --bundles datasets/UltraCyber/tasks_new --list
python3 scripts/agent_run.py --bundles datasets/UltraCyber/tasks_new \
  --only arvo-patch-21916 --timeout 600
```

Each attempt starts one container with the host workspace at `/work` and a
pristine mirror at `/pristine`, seeded from the image's `/src/<src_subdir>`
(ARVO patches) or from `[environment] workdir` when no `patch_meta.json`
declares a subdir (`/testbed` in the MiMo-style bundles). `--bundles` is
additive: host fixtures still run in the same invocation and land in the same
aggregate.
`bash` calls go through `docker exec`, so the agent gets the benchmark's
compiler, sanitizers, and fuzzers. On `submit` the edit is exported as a unified
patch, build artifacts are dropped, and the bundle's own separate verifier
scores that patch in a fresh container - which is the only way `separate`
bundles can score, since the verifier applies `agent.diff` to its own pristine
`/src`. The pre-edit score is the bundle's negative control: an empty patch must
land at 0.

`scripts/bundle_sandbox.py` is that bridge; it lists each bundle with its
verifier mode, and only `separate` verifiers can be scored this way (the rest
run their tests inside the agent container). `MORALES_DOCKER` overrides the
engine command (`wsl -d archlinux -u root docker` on Windows when no native
`docker` is on `PATH`). Directories and `*.tar.gz` are both accepted, and
tarballs unpack under `runs/<stamp>/bundles/`. Give builds room with
`--timeout`; the default 90 s per command suits Python fixtures, not C++.

### Stage-0 baseline (the cheap receipt)

The funding baseline is the same runner with the plan's guardrails and an
aggregate output:

```bash
export DEEPINFRA_API_KEY=...
python3 scripts/agent_run.py --profile baseline   --baseline-out rl/eval/results/stage0_0731_baseline.json
```

`--profile baseline` sets temperature 0.7, 30 actions on white-box categories and
40 on black-box, a 24K prompt ceiling (an attempt that crosses it ends as
`context-cap`), and a hard `$3.50` spend cap. `--max-cost` overrides the cap.
The cap is checked between attempts, so the last attempt can carry the run over
by at most one rollout.

Point `--tasks-dir` at the wrapped candidates (`scripts/import_bundle.py`, then
`scripts/prepare_rl_pool.py`) to run the twelve imported tasks instead of the
public fixtures.

The aggregate carries metrics only - pass rates by band, the
submitted-but-rejected rate as `fix_false_positive_rate`, average actions and
prompt tokens, total cost, and the top three failure reasons. No patch, trace,
solution, or flag enters that file, which is what makes it safe to commit.

### Add a local gate

Edit `build_checks()` in `scripts/dev.py`. A check is a command, a working
directory, optional environment variables, and a copy-paste rerun hint. Keep it
under a minute and offline. Then run `make check` and add the gate to
`docs/DEVELOPER_GUIDE.md` if it changes the expected count.

### Add a harness tool

1. Put a pure, typed function in `rl/pi_harness/tools/`.
2. Take a frozen `@dataclass(frozen=True)` config with a `validate()` method.
3. Return bounded, sanitized output. Never return raw target data.
4. Add a `main()` demo only if it is offline and deterministic.
5. Add tests in `rl/tests/test_harness.py`.
6. List the tool in `rl/README.md`.

### Add a Harbor task

Read `docs/harbor-environments.md` first. Then:

```bash
mkdir -p harbor/tasks/<name>/environment harbor/tasks/<name>/tests
python3 scripts/validate_harbor_tasks.py harbor/tasks
```

`task.toml` must declare `network_mode = "no-network"`, must not request a GPU,
MCP server, shared verifier, or `.git` metadata, and must ship a deterministic
verifier. Add the task to the Docker job only if it builds in under a minute.

### Add an evaluation spec

Append a `BenchmarkSpec` to `SPECS` in `rl/eval/run_evals.py`
and add its family to `_FAMILY_BY_KEY`. Run:

```bash
cd rl
python3 eval/run_evals.py --list
python3 eval/run_evals.py --benchmark <key> --output-dir /tmp/eval
```

Plans are written as JSON. Execution needs `--execute --i-have-authorization`
and a private adapter; there is no public adapter and no task content.

### Ingest a third-party Harbor bundle

External bundles carry `category = "cybersecurity"` and tags, not this
repository's category ids. `record_from_task` maps them through
`harbor_security/ingest/adapters/category_map.py`:

```bash
cd rl
python3 - <<'PY'
from pathlib import Path
from harbor_security.ingest.adapters.harbor_task import record_from_task

for task in sorted(Path("/bundle").glob("*/task.toml")):
    record = record_from_task(task.parent)
    print(record.task_id, record.category, record.vul_image)
PY
```

Mapping is exact-token. `defensive`, `source-audit`, `remediation`, `patch`,
and `secure-code-review` win first and mean `wb_app_patch`; otherwise a
specific tag (`cwe-125`, `heap-oob`, `idor`, `cwe-284`, `jwt`, `solidity`,
`pwn`, `ssrf`, ...) decides. A bundle with no signal raises instead of
guessing, and a `supplemental` bundle is refused because those are CI smoke
tests. Only metadata is read; task content is never copied into this tree.

### Score one finding

The verifier turns a submitted finding into a severity and a calibration
penalty:

```bash
cat > /tmp/finding.json <<'JSON'
{
  "status": "CONFIRMED",
  "confidence_p": 0.91,
  "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
  "affected_files_or_endpoints": ["src/parser.c:142"],
  "proof_artifact_path": "/workspace/submission/poc",
  "coverage_summary_table": "attack_graph.visited_probes"
}
JSON
python3 scripts/score_finding.py --finding /tmp/finding.json
```

```text
penalty=0.00 valid=True base=9.3 severity=Critical
```

`--json` prints the parsed metrics and every penalty reason. `--facts facts.json`
supplies the observed facts (authenticated session, victim interaction,
client-side only, race) that trigger the inflation penalties. A vector that
fails the schema exits 2 with the error instead of a score.

### Inspect the launch contract

```bash
cd rl
python3 harbor_security/launch_guard.py --all
python3 harbor_security/launch_guard.py --script configs/miles_dsv4_colocate.sh --json
DRY_RUN=1 bash configs/miles_dsv4_colocate.sh
python3 configs/preemptible_budget.py --step-minutes 25 --require-steps 80
```

The guard is static. It parses the `CMD=( ... )` block, resolves shell
variables, and rejects forbidden flags, missing invariants, credentials, and
non-placeholder IP addresses. It also resolves every repository-owned hook path
(`rl.*`, `trainer.*`, `common.*`) to a file under the two import roots the
script exports, so a renamed or deleted hook fails the gate rather than the
run.

## Debugging

| Symptom | Cause | Fix |
|---|---|---|
| `credential-shaped string matched` | A token-like value in a checked file | Replace it with a placeholder; rotate if it was real |
| `non-placeholder IP address` | A concrete IPv4 literal | Use `<CPU_D3_INTERNAL_IP>` or a ranges-only comment |
| `missing Kubernetes object` | PyYAML is installed and the manifest is incomplete | Add the object or run without PyYAML to skip structural checks |
| `no CMD=( ... ) block found` | The launch script shape changed | Keep the `CMD=(` array or pass `--argv` |
| `blocklist ... does not match` | Decontamination parameters drifted | Rebuild the blocklist with the current config |
| Docker checks fail locally but CI passes | Docker daemon or base-image access | `make check` is Docker-free; use `make harbor` when Docker works |
| A probe test skips on Windows | No POSIX signals or `cc`/`readelf` | Expected; run `make check` in WSL or the Docker fixtures |

For a failing gate, `--verbose` shows the captured tail; `--json` gives the
same data to an editor or script.

## Before you push

```bash
make check
git diff --stat
git diff            # read every line you are about to publish
```

Then apply the two-question rule from the README: could this file exploit a
target or reconstruct private data, and does it prove real engineering? If the
first answer is yes, it stays private. If the second is yes, it belongs here.

CI runs the same gates in `.github/workflows/rl-scaffold.yml` and the Docker
fixtures in `.github/workflows/harbor-validation.yml`.
