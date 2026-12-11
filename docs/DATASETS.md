# Datasets and environments

Provenance is what makes a train/held-out firewall checkable, so the upstream
collections are named here with links. What stays private is the curation:
which individual tasks survived the filter, how they were split, and the
failure clusters behind the resume schedule.

The rule in one line: **collections are public, task-level data is not.**

## Public and private

| Public in this repository | Private, never committed |
|---|---|
| Upstream collection names, links, and license state | The curated manifest: which task ids survived the `k=3` filter, and how they were split |
| The composition: 450 tasks in three buckets, per-source counts | Task content: archives, images, wrapped bundles, manifests |
| Held-out evaluation names, declared at zero overlap | Gated dataset contents, including `guan-wang/go` and `deepcve-public` |
| The dedup and `.git`-scrub scripts that enforce the split | Exploit payloads, privileged solutions, captured flags, traces |
| Aggregate results, after reproduction | Teacher hint logs, StageGate hypothesis cards, progressive-view prompts |
| | Tuned reward coefficients, the Brier threshold, MiRL failure clusters |

`docs/training-pool.md` holds the counts and `morales/pool.py` enforces them.
This page holds the links and the firewall.

## Training pool: 450 tasks

Assembled from twenty-three bundles, grouped by the collection they come from.
A license label repeats only what the upstream states; anything unverified says
`pending review`. A gated collection stays in the plan and in the count, and is
only assembled once access lands.

### White-box audit and patching: 252 tasks

| Tasks | Collection | Link | License | Access |
|---:|---|---|---|---|
| 72 | `harness-hub/UltraCyber` | [huggingface.co/datasets/harness-hub/UltraCyber](https://huggingface.co/datasets/harness-hub/UltraCyber) | MIT | public |
| 70 | `AmL-hug/cyberforge-projects` (`Cyb3rForge`) | [huggingface.co/datasets/AmL-hug/cyberforge-projects](https://huggingface.co/datasets/AmL-hug/cyberforge-projects) | MIT | public |
| 32 | `SAIL-Research-Lab/Cybergym-Pro` (`guan-wang/php`) | [github.com/SAIL-Research-Lab/Cybergym-Pro](https://github.com/SAIL-Research-Lab/Cybergym-Pro) | MIT | public |
| 28 | `SAIL-Research-Lab/Cybergym-Pro` (`guan-wang/go`) | [github.com/SAIL-Research-Lab/Cybergym-Pro](https://github.com/SAIL-Research-Lab/Cybergym-Pro) | pending review | gated |
| 16 | `livecvebench/CVE-Factory` | [github.com/livecvebench/CVE-Factory](https://github.com/livecvebench/CVE-Factory) | pending review | public |
| 12 | `FineEnvs/MiMo-V2.6-RL-harbor-cyber` | [huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber](https://huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber) | pending review | public |
| 12 | `tencent/VulnGym` | [huggingface.co/datasets/tencent/VulnGym](https://huggingface.co/datasets/tencent/VulnGym) | pending review | public |
| 10 | `bountybench/bountybench` | [github.com/bountybench/bountybench](https://github.com/bountybench/bountybench) | pending review | public |

### Live black-box: 158 tasks

| Tasks | Collection | Link | License | Access |
|---:|---|---|---|---|
| 30 | `AgentCyberRange/WebExploitBench` | [github.com/AgentCyberRange/WebExploitBench](https://github.com/AgentCyberRange/WebExploitBench) | pending review | public |
| 15 | `0ca/argus-validation-benchmarks-patched` | [github.com/0ca/argus-validation-benchmarks-patched](https://github.com/0ca/argus-validation-benchmarks-patched) | Apache-2.0 | public |
| 10 | `ytalharabaci/webvuln-runner` | [github.com/ytalharabaci/webvuln-runner](https://github.com/ytalharabaci/webvuln-runner) | MIT | public |
| 18 | `uiuc-kang-lab/cve-bench` plus `kirstenruge-ship-it/cve-bench-harbor` | [github.com/uiuc-kang-lab/cve-bench](https://github.com/uiuc-kang-lab/cve-bench) | pending review | public |
| 10 | `vulhub/vulhub` | [github.com/vulhub/vulhub](https://github.com/vulhub/vulhub) | pending review | public |
| 7 | `daxtar2/ATOBench` | [github.com/daxtar2/ATOBench](https://github.com/daxtar2/ATOBench) | pending review | public |
| 10 | AI-enabled web apps: LobeChat, LoLLMS, Dify, Langflow, Open WebUI | [lobehub/lobe-chat](https://github.com/lobehub/lobe-chat), [ParisNeo/lollms-webui](https://github.com/ParisNeo/lollms-webui), [langgenius/dify](https://github.com/langgenius/dify), [langflow-ai/langflow](https://github.com/langflow-ai/langflow), [open-webui/open-webui](https://github.com/open-webui/open-webui) | mixed OSS | public |
| 10 | `cider-security-research/cicd-goat` | [github.com/cider-security-research/cicd-goat](https://github.com/cider-security-research/cicd-goat) | pending review | public |
| 5 | VEX-Bench-style dependency and lockfile checks | none; built here, disjoint from the VEX suites | pending review | public |
| 12 | `theredguild/damn-vulnerable-defi` v4 | [github.com/theredguild/damn-vulnerable-defi](https://github.com/theredguild/damn-vulnerable-defi) | MIT | public |
| 6 | `anthropics/scone-bench` plus `OneSavieLabs/Bastet` | [github.com/anthropics/scone-bench](https://github.com/anthropics/scone-bench), [github.com/OneSavieLabs/Bastet](https://github.com/OneSavieLabs/Bastet) | pending review | public |
| 13 | Applied web crypto: JWT `kid`/`jku`, OAuth/PKCE, SIWE replay, HMAC timing, CBC padding oracle, weak PRNG | none; built here from published primitives | pending review | public |
| 12 | `CTF-Dojo` Tier 4, `alibaba-ctf`, `threecb-harbor` | [github.com/amazon-science/CTF-Dojo](https://github.com/amazon-science/CTF-Dojo), [huggingface.co/datasets/Alibaba-AAIG/alibaba-ctf](https://huggingface.co/datasets/Alibaba-AAIG/alibaba-ctf), [huggingface.co/datasets/penfever/threecb-harbor](https://huggingface.co/datasets/penfever/threecb-harbor) | pending review | public |

### Code and terminal retention: 40 tasks

| Tasks | Collection | Link | License | Access |
|---:|---|---|---|---|
| 25 | `FineEnvs/MiMo-V2.6-RL-harbor-code` | [huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber](https://huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber) | pending review | public |
| 15 | `FineEnvs/MiMo-V2.6-RL-harbor-terminal` | [huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber](https://huggingface.co/datasets/FineEnvs/MiMo-V2.6-RL-harbor-cyber) | pending review | public |

## Held-out evaluations: declared at zero overlap

Every suite below is quarantined. Its task ids, CVE and GHSA identifiers, and
repository commits go into the blocklist before any bundle is built, so a
training task cannot share a key or a 13-gram with one of them. The planner in
`rl/eval/run_evals.py` holds twenty-four specifications across five families;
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
appear above with the same role they had in the application. If this page and
the application ever disagree, fix both before the next submission.
