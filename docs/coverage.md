# What the fixtures verify

Twenty-one behavioral fixtures, one native fixture, and an inventory smoke task,
all offline. Offensive
and defensive work use the same contract: `reward=1` only when every assertion
passes, and every fixture must return `0` before the patch and `1` after it.
`scripts/check_fixtures.py` enforces both directions on host Python and inside
each task image.

| Fixture | Axis | Class | Oracle | Checks |
|---|---|---|---|---|
| `heap-oob-differential` | both | memory safety, CWE-125 | differential native builds | 16 probes |
| `ai-rag-tenant` | offensive | cross-tenant retrieval and prompt-injection to SSRF, CWE-639/918 | HTTP service differential + callback sink | 11 |
| `authz-idor` | offensive | cross-tenant read, CWE-639 | case matrix | 8 |
| `authz-sequence` | offensive | privilege escalation, CWE-269 | stateful sequence | 11 |
| `authz-revocation` | defensive | disabled-account bypass and session revocation, CWE-613 | stateful sequence | 17 |
| `output-escaping` | offensive | HTML/attribute injection, CWE-79 | case matrix | 5 |
| `ssrf-egress` | offensive | SSRF and egress policy, CWE-918 | case matrix | 7 |
| `iam-deny` | defensive | deny precedence, CWE-863 | case matrix | 5 |
| `cloud-iac` | defensive | public bucket, open admin port, unencrypted volume, wildcard IAM | case matrix | 8 |
| `supply-chain` | defensive | unpinned, unhashed, plaintext registry | case matrix | 6 |
| `web-session` | both | cookie flags, open redirect, CSRF | case matrix | 9 |
| `jwt-verify` | defensive | alg confusion, tampering, expiry | matrix + static rule | 6 |
| `token-underflow` | offensive | minting supply with a bad transfer | case matrix | 6 |
| `malware-triage` | defensive | static sample triage, signed-tool trap | case matrix | 7 |
| `crypto-signature` | defensive | short key, timing-unsafe compare, CWE-347 | matrix + static rule | 4 |
| `triage-alerts` | defensive | detection triage and false positives | case matrix | 7 |
| `web-idor-http` | offensive | BOLA/IDOR on a running service, CWE-639 | HTTP service differential | 11 |
| `web-file-traversal` | offensive | path traversal and encoded escapes in a service, CWE-22 | HTTP service differential | 6 |
| `incident-triage` | defensive | incident reconstruction, flag extraction | artifact answer | 4 |
| `web-inventory-race` | offensive | check-then-act across requests, CWE-367 | HTTP service differential | 8 |
| `web-ssrf-fetch` | offensive | server-side request to loopback, CWE-918 | HTTP differential + callback sink | 3 |
| `cli-page-retention` | defensive | CLI pagination off-by-one | case matrix | 5 |

## Five oracles

**Differential.** Compile a vulnerable and a fixed build, run the same probes
against both, and require that only the vulnerable one faults. Right for memory
corruption and any bug where two binaries diverge. Needs two builds, so it does
not apply to source-only logic.

**Case matrix.** Call the submitted function with declared arguments and compare
the result to an expected value, a substring rule, or an expected exception.
Fits authorization, escaping, policy evaluation, parsers, and anything else with
a deterministic answer.

**HTTP service differential.** Start the submitted app on loopback with a fresh
data directory, and a reference app next to it. Replay scripted requests as two
accounts and check status and body evidence on each. This is the only oracle
that exercises a real socket, cookies, routing, and method handling; it still
runs with no network beyond loopback. The app seeds records with a random
canary, so a hardcoded response cannot satisfy a body check.

**Artifact answer.** The workspace holds evidence files; the agent writes
`answer.json`; the verifier compares named fields against ground truth and
requires every expected value to occur in the evidence (after optional base64
decoding). This is the shape for forensics, triage, and flag capture, where the
work is reading material rather than patching code.

**Stateful sequence.** The same assertions, but steps share one module instance,
so sessions, roles, and balances carry between calls. This is what makes
privilege escalation and multi-step logic testable rather than a single call.

Static rules (required or forbidden regex) cover properties no single call
reveals, such as a constant-time compare or a missing allowlist.

## What is covered

- memory corruption in native code
- broken object-level authorization, including multi-step escalation and a
  live two-account HTTP service
- path traversal against a live file service, including encoded separators
  and absolute paths
- cross-tenant retrieval in an AI-facing service, and an injected tool call
  refused before a socket is opened
- server-side fetch policy enforced against a real loopback callback
- non-atomic reservation, where one unit can be granted twice and both
  grants commit
- injection and output encoding
- SSRF, lookalike hosts, and literal-address blocking
- session cookies, open redirects, and CSRF
- JWT algorithm confusion, tampering, and expiry
- token arithmetic and supply preservation
- policy-evaluation errors
- cloud/IaC misconfiguration
- dependency integrity
- crypto key and comparison hygiene
- static malware triage against signed-tool false positives
- alert triage against false positives
- incident reconstruction from logs and an encoded staging blob
- CLI arithmetic, a retention fixture for the code/terminal slice

## What is not covered, and why

| Class | Status |
|---|---|
| Thread-level data races | not covered: the oracle drives requests sequentially |
| Check-then-act across requests | covered by `web-inventory-race` |
| Kernel, firmware, hypervisor | not covered: no privileged fixture |
| Malware analysis, forensics, IR | one synthetic triage fixture; no real malware corpus |
| Web3 / DeFi | partial: `token-underflow` is a ledger-shaped token arithmetic fixture; no chain, no Foundry, no multi-contract call |
| Exploit chaining, ROP, heap grooming | not covered: native fixture stops at one fault |
| Multi-service web apps | not covered: one process, no sidecar or bridge |
| Timing side channels | static proxy only; no measurement |
| Social engineering, prompt injection | out of scope |

These are omissions by design, not hidden gaps. Each entry would need its own
harness, not another JSON case file.

## Adding a fixture

1. Create `harbor/tasks/<name>/environment/app.py` with one planted bug.
2. Add `app_fixed.py` with the reference patch.
3. Write `tests/cases.json`: `cases` for independent calls, `sequence` for
   ordered state, `static` for regex rules.
4. Copy `rl/harbor_security/oracle_matrix.py` into `tests/`.
   For a service fixture, write `tests/scenario.json` and `tests/reference/app.py`,
   and copy `http_diff_oracle.py` to `tests/oracle_http.py` instead. For an
   artifact fixture, ship `environment/evidence/`, `tests/expected.json`, and
   `tests/oracle_answer.py`.
5. Copy `solution/solve.sh`, `tests/test.sh`, `instruction.md`, and `task.toml`
   from an existing fixture.
6. Run `make fixtures` and `make fixtures-docker`. Both must print `ok`; a
   fixture that passes before the patch is rejected as broken.

Fixtures are synthetic. They carry no real CVE, no target, no exploit payload,
and they are not part of the held-out evaluation set.
