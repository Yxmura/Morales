# What the fixtures verify

The repository ships two oracle types and five small fixtures. Both oracles
return `reward=1` only when every assertion passes; a fixture is only useful if
it returns `0` before the patch and `1` after it, and
`scripts/check_fixtures.py` enforces exactly that.

| Fixture | Class | Oracle | Cases |
|---|---|---|---|
| `heap-oob-differential` | memory safety, CWE-125 | differential native builds | 16 probes |
| `authz-idor` | broken access control, CWE-639 | case matrix | 8 |
| `output-escaping` | injection, CWE-79 | case matrix | 5 |
| `iam-deny` | authorization logic, CWE-863 | case matrix | 5 |
| `crypto-signature` | crypto misuse, CWE-347 | case matrix + static rule | 4 |

## The two oracles

**Differential.** Compile a vulnerable and a fixed build, run the same probes
against both, and require that only the vulnerable one faults. It is the right
check for memory corruption and any bug where two binaries visibly diverge. It
needs two builds, so it does not apply to source-only logic.

**Case matrix.** Call the submitted function with declared arguments and compare
the result to an expected value, a substring rule, or an expected exception. It
fits authorization, escaping, policy evaluation, parsers, and anything else with
a deterministic answer. A small static rule set (required or forbidden regex)
covers properties that no single call reveals, such as a constant-time compare.

## What is covered

- cross-tenant reads and writes
- missing or inverted authorization checks
- HTML/attribute injection through an output sink
- deny-precedence bugs in policy evaluation
- weak keys and timing-unsafe digest comparison
- a one-byte out-of-bounds read in C

## What is not covered, and why

| Class | Status |
|---|---|
| Race conditions and TOCTOU | not covered: the oracle assumes determinism |
| Supply chain and build integrity | not covered: no artifact graph yet |
| Infrastructure and cloud misconfiguration | not covered: no provider model |
| Multi-service state machines | not covered: fixtures are single-process |
| Timing side channels | only a static proxy; no measurement |
| Social engineering, prompt injection | out of scope |

The matrix oracle is not limited to the fixtures above. Any deterministic
function with a written expected value can be added, so the honest ceiling is
the oracle type, not the code.

## Adding a fixture

1. Create `harbor/tasks/<name>/environment/app.py` with one planted bug.
2. Add `app_fixed.py` with the reference patch.
3. Write `tests/cases.json` with the expected values and any static rules.
4. Copy `cyber-specialist-rl/harbor_security/oracle_matrix.py` into
   `tests/` so the bundle is self-contained.
5. Add `solution/solve.sh`, `tests/test.sh`, `instruction.md`, and `task.toml`
   by copying an existing fixture.
6. Run `make fixtures` (host Python) and `make fixtures-docker` (the real
   images). Both must print `ok`; a fixture that passes before the patch, or
   fails after it, is rejected as broken.

Fixtures are synthetic. They carry no real CVE, no target, and no exploit
payload, and they are not part of the held-out evaluation set.
