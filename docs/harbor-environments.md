# Harbor environments

The public Harbor scaffold is deliberately CPU-only and offline at task
runtime. It contains one synthetic file-inventory task to exercise Harbor's
task layout and verifier contract; it is not a security benchmark.

## What's included

- `harbor/tasks/offline-inventory/`: a Harbor-format task with a local
  Dockerfile, synthetic CSV input, solution, and deterministic verifier.
- `scripts/validate_harbor_tasks.py`: a static preflight that checks task
  structure and rejects network-enabled, GPU-enabled, MCP-enabled, or
  `.git`-containing task bundles.
- `scripts/check_public_artifacts.py`: a path-based release guard for common
  private-data, checkpoint, and credential artifacts.
- `.github/workflows/harbor-validation.yml`: runs the preflight and its
  standard-library tests and release guard on pushes and pull requests.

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

To build the smoke-task image, Docker must be installed and its daemon
available. The initial build downloads the pinned Alpine base image and Bash;
task runtime networking is set to `no-network`.

```bash
docker build \
  -t morales/offline-inventory:local \
  harbor/tasks/offline-inventory/environment
```

To run the task with Harbor, install Harbor separately and provide a compatible
agent/model configuration. Do not use cloud sandbox providers for this
smoke-test task. No model credentials or GPU are needed for the static
preflight or Docker image build.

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
