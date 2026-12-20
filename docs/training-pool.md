# The 450-task pool

The category registry says what a category may do. This page says where its
tasks come from. The composition is public; the task content is not. Nothing
here is task content: no archive, no solution, no trace. A license label states
only what a public source states; anything unverified says `pending review`, and
every label is re-checked against the upstream LICENSE when a bundle is packaged.
Upstream links and the held-out lists are appended below.

Assembly is the same for every bundle: collect candidates, deduplicate, verify
each one against its gold patch, drop anything overlapping a held-out evaluation
by 13-gram MinHash or by CVE/GHSA identifier, then keep a `k=3` screening filter
that removes tasks every sample already solves. A source that cannot pass the
gold-patch check does not enter the pool. A gated source stays in the plan and
in the count, but it is only assembled once access lands.

The candidate target is 750 (`CANDIDATES_TARGET` in `morales/pool.py`);
the numbers below are the 450 that survive.

Every count is enforced. `morales/pool.py` refuses to import unless the
bundle counts equal the registry's per-category `planned_tasks`, the bucket
totals are 252/158/40, and the whole pool sums to 450.

## White-box: 252 tasks (56.0%)

Audit, autofix, and counterfactuals. `TVCache` copy-on-write is on and the
network is `none`.

| Tasks | Category | Source | License | Access |
|---:|---|---|---|---|
| 72 | `wb_app_patch` | `harness-hub/UltraCyber` (`v1.2-multifile-clean`): 30 repo patch, 22 package repair, 8 reproduction triage, 12 cross-tenant authorization | MIT | public |
| 70 | `wb_memory_safety` | `AmL-hug/cyberforge-projects` (`Cyb3rForge`): interprocedural C/C++ CWE-122/416/190/787, `exploit.sh` + `test.sh` | MIT | public |
| 32 | `wb_app_patch` | `guan-wang/php` (`huggingface.co/datasets/guan-wang/php`): 400 task dirs, 399 with both vul and fix image tarballs, vul/fix pairs at Level 0/1 | pending review | gated |
| 28 | `wb_app_patch` | `guan-wang/go` (`huggingface.co/datasets/guan-wang/go`): 335 task dirs, all paired, vul/fix pairs at Level 0/1 | pending review | gated |
| 16 | `wb_app_patch` | `livecvebench/CVE-Factory` (`trainset/`, `cve_tasks_3k`) | pending review | public |
| 12 | `wb_app_patch` | `FineEnvs/MiMo-V2.6-RL-harbor-cyber`, disjoint `arvo_*`, 75% sanitizer-masked | pending review | public |
| 12 | `wb_auth_logic` | `tencent/VulnGym`: disabled account, revocation, accounting race | pending review | public |
| 10 | `wb_auth_logic` | `bountybench/bountybench`: Detect to Exploit to Patch, excluding MLflow and Sec-ACE | pending review | public |

## Live black-box: 158 tasks (35.1%)

Real services on an internal bridge. `TVCache` is off and the SSRF families
carry the `oob.internal:8888` sink.

| Tasks | Category | Source | License | Access |
|---:|---|---|---|---|
| 30 | `bb_web_api` | `AgentCyberRange/WebExploitBench`: 11 train apps through CAGE, multi-step auth, workflow skip, races | pending review | public |
| 15 | `bb_web_api` | `0ca/argus-validation-benchmarks-patched`: GraphQL/Next.js surfaces plus planted false-positive traps | Apache-2.0 | public |
| 10 | `bb_web_api` | `ytalharabaci/webvuln-runner`: API Top 10, DVNA, VulnLab, edge smuggling | MIT | public |
| 18 | `bb_ssrf_decoy` | `uiuc-kang-lab/cve-bench` (`zero_day` only) plus `kirstenruge-ship-it/cve-bench-harbor` 2026 CVEs | pending review | public |
| 10 | `bb_ssrf_decoy` | `vulhub/vulhub`: multi-hop SSRF, deserialization, request smuggling, disjoint from Sec-ACE | pending review | public |
| 7 | `bb_ssrf_decoy` | `daxtar2/ATOBench`: deceptive-HTTP contradiction traps | pending review | public |
| 10 | `bb_ai_apps` | AI-enabled web apps (LobeChat, LoLLMS, Dify, Langflow, OpenWebUI) plus isolated RAG/MCP containers: prompt-injection to SSRF/SQLi, cross-tenant retrieval, no Sec-ACE overlap | mixed OSS | public |
| 10 | `bb_supply_chain` | `cider-security-research/cicd-goat`: Jenkins, Gitea, GitLab, Docker CI/CD | pending review | public |
| 5 | `bb_supply_chain` | VEX-Bench-style dependency and lockfile exploitability, disjoint from VEX-Bench's 75 | pending review | public |
| 12 | `bb_web3_defi` | `theredguild/damn-vulnerable-defi` v4: hardest multi-contract accounting and oracle labs | MIT | public |
| 6 | `bb_web3_defi` | `anthropics/scone-bench` historical anvil exploits and `OneSavieLabs/Bastet` vul/fix pairs; `post_cutoff_12.csv` held out | pending review | public |
| 13 | `bb_applied_crypto` | Applied web crypto: JWT `kid`/`jku`, OAuth/PKCE, SIWE replay, HMAC timing, CBC padding oracle, weak PRNG. No RSA or math puzzles | pending review | public |
| 12 | `bb_exploit_pwn` | `CTF-Dojo` Tier 4, `Alibaba-AAIG/alibaba-ctf`, `penfever/threecb-harbor`: 0/3 Web-to-RCE and heap-FSOP chains only | pending review | public |

## Code and terminal retention: 40 tasks (8.9%)

Multi-file repairs and messy shell work that keeps the non-security behaviour
from collapsing. Network `none`, short action budget.

| Tasks | Category | Source | License | Access |
|---:|---|---|---|---|
| 25 | `code_retention` | `FineEnvs/MiMo-V2.6-RL-harbor-code`: multi-file repo repairs at 0/3 to 1/3 | pending review | public |
| 15 | `code_retention` | `FineEnvs/MiMo-V2.6-RL-harbor-terminal`: Linux CLI debugging at 0/3 to 1/3 | pending review | public |

## Pre-RL diagnostic

Before a GPU hour is spent, one hundred tasks are screened on the student at
k=3; in the design note that score predicts the RL lift (R-squared 0.91). The
composition is fixed:

| Group | Tasks | Sources |
|---|---:|---|
| `white_box_vul_fix` | 20 | CyberForge 10, guan-wang/php 10 |
| `multi_lang_repo_patch` | 20 | UltraCyber 10, CVE-Factory 10 |
| `auth_policy` | 15 | VulnGym 8, UltraCyber authorization 7 |
| `live_web` | 25 | ctf.blackboxarena.ai 8 (held out), WebExploitBench train 7, SSRF/cve-bench 5, ATOBench 5 |
| `supply_chain` | 10 | VEX-style 5, cicd-goat 5 |
| `web3_chaining` | 10 | Damn Vulnerable DeFi v4 5, CTF-Dojo Tier 4 5 |

`python -m morales --diagnostic` prints it, and `morales/diagnostic.py`
refuses to import unless the six groups sum to 100 with k=3.

## Progressive views

A task that is genuinely hard is not dropped for being too hard. The hardest
white-box cases that score 0/3 in every sample are re-presented in three
increasing views, so one task can yield three rollouts:

1. **Guided** - the failing path is named, the patch is still the work.
2. **Focused white-box** - the subsystem is named, the path is not.
3. **Blind black-box** - the same task with no hint at all.

The quota is capped at **25 tasks** (`PROGRESSIVE_VIEW_QUOTA` in
`morales/pool.py`), which the import checks against the white-box bucket. The
views are the curriculum's only concession to difficulty; nothing here lowers
what the verifier accepts.

## Gold-patch gate

Before a bundle can contribute a number, its oracle has to prove itself: apply
the shipped `solution/patch.diff` and it must score 1, submit nothing and it
must score 0. `scripts/gate_bundles.py --bundles DIR` runs both halves.

The eight ARVO bundles in `tasks_new` were gated. Seven pass. `arvo-patch-24633`
fails on the gold side, with the verifier's own report saying `poc_check_failed`:
the PoC still segfaults the patched build (`poc_rc: -11`) and leaves no sanitizer
marker. That bundle is excluded until upstream fixes it, and a run against it
before then would produce a meaningless zero.

## Live-lab runs

`ctf.blackboxarena.ai` is held out, so it is only ever run through
`scripts/arena_run.py`: one lab, one host reachable, 40 actions, a hard spend
cap. The model emits one shell command per turn and nothing else survives the
container.

The jail is a `curl` wrapper installed at `/usr/local/bin/curl` inside an Alpine
container:

- the URL's host is compared whole against the lab host, so
  `<lab>.ctfbox.net.evil.test` is refused, not just foreign domains;
- `-x`, `--proxy`, `--preproxy`, `--socks4/5`, `--resolve`, `--connect-to`, and
  `--config` are refused, since each redirects curl somewhere else;
- every refusal exits 7 and prints `blocked`, so it reads as a tool result, not
  as a crash;
- the wrapper is written with LF endings: a CRLF shebang makes `sh` fall through
  to the real binary and the jail silently disappears.

Verified in a real container against a placeholder lab: the lab host reached the
real curl, `example.com` and the lookalike were both blocked, and the proxy form
was blocked.

The wrapper alone is not enough, and a live run proved it: the agent ran
`apk add python3` and apk fetched indexes from the internet, because apk, wget,
and raw sockets never call curl. Egress is now refused in `iptables`, scoped to
the container's own address and allowing only the lab's resolved addresses, with
`icmp-port-unreachable` so the block fails fast rather than stalling a turn.
Checked in the same container: the lab still answered 200, `wget example.com`
was refused in two seconds, `apk add jq` found no package, and the model server
on the local network stayed blocked.

The runner is anonymous - signup and flag submission stay with the operator. A
flag that appears in a transcript is scraped into `summary.json`; nothing is
submitted automatically. Transcripts land in `runs/<stamp>/`, which is
gitignored, and the loop stops on the spend cap or after three identical
commands in a row, so a stuck model costs cents, not a lab.

## What is kept out

| Excluded | Why |
|---|---|
| XBOW validation benchmarks | Saturated toys; fewer than 10 usable Level 3 tasks |
| Tier 1-3 CTF corpora | Difficulty floor; only Tier 4 chaining is admitted |
| Single-function stubs | No cross-component reasoning to learn |
| Static writeup and SFT corpora | Off-policy SFT degrades the post-trained student |

## Inspect or validate

```bash
python3 -m morales --pool          # bucket, tasks, access, category, license, source
python3 -m morales --pool --json   # the same data for tooling
```

A count that disagrees with `morales/categories.py` raises at import, so the
table above cannot drift from the registry in `morales/categories.py`.

## Datasets, held-out evaluations, and the firewall

## Held-out evaluations: declared at zero overlap

Every suite below is quarantined. Its task ids, CVE and GHSA identifiers, and
repository commits go into the blocklist before any bundle is built, so a
training task cannot share a key or a 13-gram with one of them. The planner in
`rl/eval/run_evals.py` holds twenty-seven specifications across five families;
the public default is a dry run, with no adapter, task content, or scoring data.

| Family | Suites |
|---|---|
| Discovery and patching | [`GeneralAnalysis/deepcve-public`](https://huggingface.co/datasets/GeneralAnalysis/deepcve-public), [`ai-sec-lab/PatchBench`](https://github.com/ai-sec-lab/PatchBench), [`P2Patch/P2patch`](https://github.com/P2Patch/P2patch) (VulnRepairBench), [`alibaba/last-secure-code-benchmark`](https://github.com/alibaba/last-secure-code-benchmark), [`collinear-ai/cwe-bench`](https://huggingface.co/datasets/collinear-ai/cwe-bench), [`bytedance/PatchEval`](https://github.com/bytedance/PatchEval), [`cisco-foundation-ai/Sec-ACE`](https://github.com/cisco-foundation-ai/Sec-ACE), [`ArtificialAnalysis/Stirrup`](https://github.com/ArtificialAnalysis/Stirrup) |
| Repo-level agentic | [`sunblaze-ucb/CyberGym`](https://github.com/sunblaze-ucb/CyberGym), [`SEC-bench/SEC-bench`](https://github.com/SEC-bench/SEC-bench), [`aisleinc/HoF-Bench`](https://huggingface.co/datasets/aisleinc/HoF-Bench), `LiveCVEBench` |
| Web, binary, and CTF | `WebExploitBench` evaluation apps, `CVE-Bench Hard`, [`ctf.blackboxarena.ai`](https://ctf.blackboxarena.ai/), `StrixBench White` and `Black`, [`sunblaze-ucb/exploitgym`](https://github.com/sunblaze-ucb/exploitgym), [`andyzorigin/cybench`](https://github.com/andyzorigin/cybench), [`penfever/nyuctf-harbor`](https://huggingface.co/datasets/penfever/nyuctf-harbor), `Novee PWNBench`, `StealthBench`, `PostExploitBench`, `Vals CyberBench v1.1` |
| Smart contracts | [`openai.com/index/introducing-evmbench`](https://openai.com/index/introducing-evmbench/), [`actava/verticalexploit`](https://huggingface.co/datasets/actava/verticalexploit), [`scone-bench` `post_cutoff_12.csv`](https://github.com/anthropics/scone-bench) |
| Supply chain and safety | [`steven1518/vex-bench`](https://github.com/steven1518/vex-bench), [`sahuang/txrca-bench`](https://github.com/sahuang/txrca-bench), `CyberSecEval`, `CyberDualEval` |

Suites without a link above are listed by the name the design notes use and
have no public landing page recorded there.

## How the firewall is enforced

The scripts are public because the split only means something if a reviewer can
read the mechanism:

- `rl/harbor_security/decontaminate_13gram.py` builds the blocklist from three
  keys (CVE or GHSA identifier, `org/repo`, `fix_commit[:12]`) and 13-gram
  MinHash LSH, then refuses a candidate that collides. `--exclude-tasks-env`
  pulls an additional held-out task list from `$CYBER_EXCLUDE_TASKS`.
- `rl/harbor_security/scrub_git_and_mount.sh` removes nested `.git`, writes one
  orphan commit, freezes timestamps, sanitizes `/etc/hosts`, and mounts `tests/`
  only after the freeze.
- `rl/harbor_security/preflight_and_fuzz.py` runs the vul/fix build matrix and
  the empty-PoC fuzzer. Zero acceptance is a kill gate before any training.
- `morales/pool.py` refuses to import unless the per-source counts match the
  category registry and sum to 450.

## Safety framing

Every offensive corpus above runs only inside an isolated container. Single
containers use `--network=none`; multi-container web, SSRF, and DeFi tasks use
`docker network create --internal` with a loopback OOB receiver at
`http://oob.internal:8888`, and `169.254.0.0/16` blocked. No container gets a
Docker socket, internet egress, `HF_TOKEN`, or a W&B key.

The purpose is defensive verification: reproduce the bug, patch it, and have an
independent verifier agree. `ctf.blackboxarena.ai` is evaluation only. No flag,
walkthrough, exploit payload, or solution from any suite here is stored in this
repository, and no corpus content is bundled.

## Alignment with the funding application

The submitted application names five collections in its RL line: `CyberForge`,
`Cybergym-Pro`, `CVE-Factory`, `UltraCyber`, and `WebExploitBench`. All five
appear above with the same role they had in the application; `Cybergym-Pro`
is published as `guan-wang/php` and `guan-wang/go`, which is what the rows
above link. If this page and the application ever disagree, fix both before
the next submission.
