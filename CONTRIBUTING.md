# Contributing

Morales is a public engineering scaffold for safety-bounded security research.
Contributions are welcome when they improve reproducibility, isolation, or
developer experience within that scope. Start with the
[developer guide](docs/DEVELOPER_GUIDE.md).

## Setup

No install step is required. You need Python 3.10+ and bash; Docker is optional
and only used by the Harbor fixtures.

```bash
git clone https://github.com/Yxmura/Morales.git
cd Morales
make check
```

`make check` runs every CPU-only gate in about three seconds. If it passes, your
environment matches CI.

## What to work on

Good first contributions:

- clarify a doc or an error message;
- add a deterministic test for an untested edge case;
- add a local-only tool with bounded, sanitized output;
- tighten a release guard or a Harbor preflight check;
- improve the developer runner without adding a dependency.

Out of scope for this repository:

- autonomous exploitation, payload generation, or scanning real systems;
- model weights, assembled training corpora, exploit traces, flags, or tuned
  reward heuristics;
- credentials, private endpoints, or third-party vulnerability details;
- benchmark claims without an authorized, reproducible run and a license
  review.

## Make targets

| Command | Runs |
|---|---|
| `make check` | every CPU-only gate: compile, tests, guards, shell, dry run |
| `make doctor` | Python, bash, Docker, and PyYAML availability |
| `make test` | both unit-test suites |
| `make guard` | Harbor layout, release boundary, docs links, launch guard |
| `make eval` | the plan-only Stage-3 cascade |
| `make harbor` | Docker build plus differential oracle and empty-PoC fuzz |
| `make clean` | local caches and generated plans |

## Tests

- Put tooling tests in `tests/`; put scaffold tests in
  `cyber-specialist-rl/tests/`.
- Each behaviour change needs a test that fails before it and passes after it.
- Tests must not use the network, a GPU, a real target, or a shared credential.
- Prefer `unittest`; the scaffold is stdlib-only and must stay that way.
- Keep output deterministic: fixed seeds, sorted results, no timestamps in
  assertions.

Run a single module:

```bash
cd cyber-specialist-rl
python3 -m unittest tests.test_rewards -v
```

## Pull requests

Before opening a PR:

1. `make check` passes.
2. `git diff` is limited to the change you intend.
3. No secret, private artifact, or unpatched third-party detail is included.
4. New behaviour is documented where a reader will look first.
5. If you changed a test count, update the root README, `docs/PROPOSAL.md`, and
   `cyber-specialist-rl/README.md` in the same commit.

Describe what changed, why, how you checked it, and what you did not verify.
Small, reviewable commits are preferred.

## Security

Do not report vulnerabilities in this repository through a public issue. See
[SECURITY.md](SECURITY.md). Do not test third-party systems with this code.
