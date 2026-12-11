# Harbor environments

The public Harbor scaffold is deliberately CPU-only and offline at task
runtime. It contains twenty-three synthetic tasks: an inventory smoke test, one
differential native build, fifteen case matrices (two stateful), four HTTP
services scored against a reference, and one artifact triage task.
None is a production security benchmark.

## What's included

- `harbor/tasks/offline-inventory/`: a Harbor-format task with a local
  Dockerfile, synthetic CSV input, solution, and deterministic verifier.
- `harbor/tasks/heap-oob-differential/`: a 16-byte guarded heap buffer with a
  one-byte out-of-bounds read (CWE-125). The agent patches the source; the
  verifier compiles the submission, proves that the reference build still
  faults, and requires every probe from 0 to 4096 bytes to exit cleanly.
- Twenty pure-Python fixtures for access control, multi-step escalation,
  disabled-account revocation, injection, SSRF, web sessions and CSRF, JWT
  verification, token arithmetic, policy evaluation, cloud configuration,
  dependency integrity, crypto hygiene, malware triage, and alert triage.
  Fifteen are case matrices, each with a `cases.json`; the verifier calls the
  submitted functions and compares declared outcomes. Two of those are
  stateful sequences (`authz-sequence`, `authz-revocation`) where the calls
  share one module instance.
- Four fixtures are HTTP services: `web-idor-http`, `web-file-traversal`,
  `web-inventory-race`, and `web-ssrf-fetch` start the submitted app on
  loopback and replay a request script against a reference, so routing,
  cookies, per-object authorization, path confinement, check-then-act
  atomicity, and server-side fetch policy are exercised over a real socket.
  The SSRF case additionally requires zero hits on a local callback sink.
- `incident-triage` is the artifact shape: logs and a base64 blob in
  `environment/evidence/`, an `answer.json` submission, and field-by-field
  comparison against ground truth. [`coverage.md`](coverage.md) maps the classes, the
  offensive/defensive axis, and the gaps.
- `scripts/validate_harbor_tasks.py`: a static preflight that checks task
  structure and rejects network-enabled, GPU-enabled, MCP-enabled, or
  `.git`-containing task bundles.
- `scripts/check_fixtures.py`: runs every case-matrix fixture twice, unpatched
  and patched, and fails if the reward is not `0` then `1`.
- `scripts/check_public_artifacts.py`: a path-based release guard for common
  private-data, checkpoint, and credential artifacts.
- `.github/workflows/harbor-validation.yml`: runs the preflight and its
  standard-library tests and release guard on pushes and pull requests. Its
  Docker job builds the differential fixture, runs
  `harbor_security/assay_diff_oracle.py` and
  `harbor_security/preflight_and_fuzz.py` inside the container with
  `--network none`, and checks that the task solution earns reward `1` while
  the unpatched source earns `0`.

The preflight inspects files only. It does not build images, run containers,
load benchmark datasets, or start an agent. The task runs the verifier in a
separate offline environment so its expected output is not exposed to the
agent.

## Validate locally

From the repository root:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
python3 scripts/validate_harbor_tasks.py harbor/tasks
python3 scripts/check_public_artifacts.py
```

To build either task image, Docker must be installed and its daemon available.
The builds download the pinned Debian or Alpine base image; task runtime
networking is set to `no-network`.

```bash
docker build \
  -t morales/offline-inventory:local \
  harbor/tasks/offline-inventory/environment

docker build \
  -t morales/heap-oob-differential:local \
  harbor/tasks/heap-oob-differential/environment
```

Run the differential oracle and the empty-PoC gate the same way CI does:

```bash
docker run --rm --network none \
  -v "$PWD:/repo:ro" \
  morales/heap-oob-differential:local \
  python3 /repo/rl/harbor_security/assay_diff_oracle.py \
    /opt/fixture/vuln /opt/fixture/fixed --iterations 16

docker run --rm --network none \
  -v "$PWD:/repo:ro" \
  morales/heap-oob-differential:local \
  python3 /repo/rl/harbor_security/preflight_and_fuzz.py \
    fuzz /opt/fixture/verify_submission.py "{INPUT}" --iterations 32
```

To run a task with Harbor, install Harbor separately and provide a compatible
agent/model configuration. Do not use cloud sandbox providers for these
synthetic tasks. No model credentials or GPU are needed for the static
preflight or Docker image builds.

## Adding a task

Each public task must have an explicit source and license review, deterministic
tests, and a documented network boundary. The preflight requires
`environment.network_mode = "no-network"` and rejects GPU requests, MCP
servers, shared verifiers, and embedded `.git` metadata. Do not add
third-party targets, credentials, private datasets, or unpublished
vulnerability material.

The release guard checks tracked and non-ignored untracked paths. It is a
defense-in-depth check, not a content scanner or a substitute for reviewing the
actual diff and enabling GitHub secret scanning.
