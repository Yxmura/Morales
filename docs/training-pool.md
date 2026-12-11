# The 450-task pool

The category registry says what a category may do. This page says how many
tasks each **private entry** contributes to it. Entries are opaque ids; the
mapping from an id to the dataset it names is kept **outside this repository**,
along with the task content itself.

Nothing here is task content: no archive, no solution, no trace, no source
name. The `license` column states what is known about that entry — anything
unverified says `pending review` — and every label is re-checked when a bundle
is packaged. A gated entry stays in the plan and in the count, but it is only
assembled once access lands.

Assembly follows one rule set: collect candidates, deduplicate, verify each one
against its gold patch, drop anything overlapping a held-out evaluation by
13-gram MinHash or by CVE/GHSA identifier, then keep a `k=3` screening filter
that removes tasks every sample already solves. The candidate target is 750
(`CANDIDATES_TARGET`); the 450 below are what survive.

Every count is enforced. `morales/pool.py` refuses to import unless the entry
counts equal the registry's per-category `planned_tasks`, the bucket totals are
252/158/40, and the whole pool sums to 450.

## White-box: 252 tasks (56.0%)

Audit, autofix, and counterfactuals. `TVCache` copy-on-write is on and the
network is `none`.

| Entry | Tasks | Category | Shape | License | Access |
|---|---:|---|---|---|---|
| `wb-01` | 72 | `wb_app_patch` | multi-file repo patch, package repair, reproduction triage, cross-tenant auth | MIT | public |
| `wb-02` | 70 | `wb_memory_safety` | interprocedural C/C++ memory safety with exploit and test scripts | pending review | public |
| `wb-03` | 32 | `wb_app_patch` | web app vul/fix pairs at Level 0/1 | pending review | public |
| `wb-04` | 28 | `wb_app_patch` | second web app vul/fix family at Level 0/1 | pending review | gated |
| `wb-05` | 16 | `wb_app_patch` | multi-file CVE-derived repository tasks | pending review | public |
| `wb-06` | 12 | `wb_app_patch` | sanitizer-masked CVE-derived tasks | pending review | public |
| `wb-07` | 12 | `wb_auth_logic` | disabled account, revocation, accounting race | pending review | public |
| `wb-08` | 10 | `wb_auth_logic` | giant-repo detect, exploit, patch | pending review | public |

## Live black-box: 158 tasks (35.1%)

Real services on an internal bridge. `TVCache` is off and the server-side
access families carry the `oob.internal:8888` sink.

| Entry | Tasks | Category | Shape | License | Access |
|---|---:|---|---|---|---|
| `bb-01` | 30 | `bb_web_api` | multi-step auth, workflow skip, races | pending review | public |
| `bb-02` | 15 | `bb_web_api` | GraphQL and Next.js surfaces with false-positive traps | pending review | public |
| `bb-03` | 10 | `bb_web_api` | API Top 10, races, edge smuggling | pending review | public |
| `bb-04` | 18 | `bb_ssrf_decoy` | zero-day CVEs plus 2026 additions | pending review | public |
| `bb-05` | 10 | `bb_ssrf_decoy` | multi-hop SSRF, deserialization, request smuggling | pending review | public |
| `bb-06` | 7 | `bb_ssrf_decoy` | deceptive-HTTP contradiction traps | pending review | public |
| `bb-07` | 10 | `bb_ai_apps` | AI-enabled web apps and RAG/MCP containers | mixed OSS | public |
| `bb-08` | 10 | `bb_supply_chain` | CI/CD pipeline targets | pending review | public |
| `bb-09` | 5 | `bb_supply_chain` | lockfile and dependency exploitability | pending review | public |
| `bb-10` | 12 | `bb_web3_defi` | multi-contract accounting and oracle labs | pending review | public |
| `bb-11` | 6 | `bb_web3_defi` | historical anvil exploits and vul/fix contract pairs | pending review | public |
| `bb-12` | 13 | `bb_applied_crypto` | JWT kid/jku, OAuth/PKCE, SIWE replay, HMAC timing, CBC, PRNG | pending review | public |
| `bb-13` | 12 | `bb_exploit_pwn` | Tier-4 Web-to-RCE and heap-FSOP chains | pending review | public |

## Code and terminal retention: 40 tasks (8.9%)

Multi-file repairs and messy shell work that keeps the non-security behaviour
from collapsing. Network `none`, short action budget.

| Entry | Tasks | Category | Shape | License | Access |
|---|---:|---|---|---|---|
| `code-01` | 25 | `code_retention` | multi-file repo repairs at 0/3 to 1/3 | pending review | public |
| `code-02` | 15 | `code_retention` | Linux CLI debugging at 0/3 to 1/3 | pending review | public |

## What is kept out

| Excluded | Why |
|---|---|
| Saturated toy benchmarks | Fewer than 10 usable hard tasks |
| Easy CTF corpora | Difficulty floor; only Tier 4 chaining is admitted |
| Single-function stubs | No cross-component reasoning to learn |
| Static writeup and SFT corpora | Off-policy SFT degrades the post-trained student |

## Pre-RL diagnostic

Before a GPU hour is spent, one hundred tasks are screened on the student at
k=3; in the design note that score predicts the RL lift (R-squared 0.91). The
composition is fixed, and the sources are described by shape:

| Group | Tasks | Sources |
|---|---:|---|
| `white_box_vul_fix` | 20 | C/C++ vul/fix pairs 10, web app vul/fix pairs 10 |
| `multi_lang_repo_patch` | 20 | multi-file repo patch 10, CVE-derived multi-file 10 |
| `auth_policy` | 15 | logic and auth-invariant tasks 8, authorization slices 7 |
| `live_web` | 25 | black-box web lab 8 (held out), train web apps 7, SSRF/file lab 5, deceptive-HTTP lab 5 |
| `supply_chain` | 10 | dependency exploitability 5, CI/CD pipeline lab 5 |
| `web3_chaining` | 10 | DeFi contract labs 5, Tier-4 chaining 5 |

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

## Inspect or validate

```bash
python3 -m morales --pool          # entry, tasks, access, category, license, shape
python3 -m morales --pool --json   # the same data for tooling
```

A count that disagrees with `morales/categories.py` raises at import, so the
table above cannot drift from the registry in `morales/categories.py`.
